"""Opt-in deterministic dense record renderer (KV pipe-delimited / TSV+header).

Experimental alternative encoding measured in research experiment A1:
- Single record (``N == 1``): space-delimited ``k=v`` (``kv_space``) avoids header/legend overhead and beats pipe-delimited ``kv`` on BPE tokenizers.
- Batches (``N >= 2``): ``TSV + header`` amortizes column names and cuts tokens
  ~39-40% versus compact JSON on cl100k_base / o200k_base with zero translation.

Pure standard library, deterministic, reversible for flat scalar mappings.
Never activated by default; callers opt in explicitly.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal

DenseMode = Literal["auto", "kv", "kv_space", "tsv"]

_MISSING = r"\M"
_NULL = r"\N"


@dataclass(frozen=True)
class DenseRenderResult:
    """Outcome of rendering flat scalar records into TSV or KV form."""

    applied: bool
    format: str
    text: str
    columns: tuple[str, ...]
    record_count: int
    reason: str = "ok"


def _escape(value: str, *, escape_sep: str | None = None) -> str:
    out = (
        value.replace("\\", "\\\\")
        .replace("\t", "\\t")
        .replace("\n", "\\n")
        .replace("\r", "\\r")
    )
    if escape_sep is not None:
        out = out.replace(escape_sep, "\\" + escape_sep).replace("=", "\\=")
    return out


def _unescape(token: str) -> str:
    out: list[str] = []
    i = 0
    n = len(token)
    while i < n:
        ch = token[i]
        if ch == "\\" and i + 1 < n:
            nxt = token[i + 1]
            if nxt == "t":
                out.append("\t")
            elif nxt == "n":
                out.append("\n")
            elif nxt == "r":
                out.append("\r")
            elif nxt in ("\\", "|", " ", "="):
                out.append(nxt)
            else:
                out.append("\\" + nxt)
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _split_unescaped(line: str, sep: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if ch == "\\" and i + 1 < n:
            buf.append(ch)
            buf.append(line[i + 1])
            i += 2
            continue
        if ch == sep:
            parts.append("".join(buf))
            buf.clear()
            i += 1
            continue
        buf.append(ch)
        i += 1
    parts.append("".join(buf))
    return parts


def _encode_scalar(val: Any, *, escape_sep: str | None = None) -> str | None:
    if val is None:
        return _NULL
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, (int, float)):
        return str(val)
    if isinstance(val, str):
        if val in (_NULL, _MISSING):
            return "\\" + val
        return _escape(val, escape_sep=escape_sep)
    return None


def _decode_cell(raw: str) -> tuple[bool, str | None]:
    """Return ``(present, value)``."""
    if raw == _MISSING:
        return False, None
    if raw == _NULL:
        return True, None
    if raw in ("\\" + _NULL, "\\" + _MISSING):
        return True, raw[1:]
    return True, _unescape(raw)


def render_dense_records(
    records: Sequence[Mapping[str, Any]],
    *,
    mode: DenseMode = "auto",
    columns: Sequence[str] | None = None,
) -> DenseRenderResult:
    """Render flat scalar records deterministically as KV (N=1) or TSV (N>=2).

    Fails open (``applied=False``) on empty input, invalid mode, non-mapping
    records, nested/non-scalar values, or column names containing control chars.
    """
    if mode not in ("auto", "kv", "kv_space", "tsv"):
        return DenseRenderResult(False, mode, "", (), 0, reason="invalid_mode")
    if not records:
        return DenseRenderResult(False, mode, "", (), 0, reason="empty_records")
    if any(not isinstance(rec, Mapping) for rec in records):
        return DenseRenderResult(False, mode, "", (), len(records), reason="non_mapping_record")

    if columns is not None:
        cols = tuple(columns)
        if not cols or len(set(cols)) != len(cols):
            return DenseRenderResult(False, mode, "", (), len(records), reason="invalid_columns")
    else:
        ordered: dict[str, None] = {}
        for rec in records:
            for key in rec:
                if not isinstance(key, str):
                    return DenseRenderResult(False, mode, "", (), len(records), reason="non_string_key")
                ordered.setdefault(key, None)
        cols = tuple(ordered)
    if not cols or any(not isinstance(c, str) or not c or any(ch in "\t\n\r" for ch in c) for c in cols):
        return DenseRenderResult(False, mode, "", (), len(records), reason="invalid_columns")

    chosen = ("kv_space" if len(records) == 1 else "tsv") if mode == "auto" else mode
    if chosen in ("kv", "kv_space"):
        sep = " " if chosen == "kv_space" else "|"
        lines: list[str] = []
        for rec in records:
            fields: list[str] = []
            for col in cols:
                k = _escape(col, escape_sep=sep)
                if col not in rec:
                    fields.append(f"{k}={_MISSING}")
                else:
                    enc = _encode_scalar(rec[col], escape_sep=sep)
                    if enc is None:
                        return DenseRenderResult(False, chosen, "", cols, len(records), reason="non_scalar_value")
                    fields.append(f"{k}={enc}")
            lines.append(sep.join(fields))
        return DenseRenderResult(True, chosen, "\n".join(lines), cols, len(records))

    header = "\t".join(_escape(c) for c in cols)
    rows = [header]
    for rec in records:
        cells: list[str] = []
        for col in cols:
            if col not in rec:
                cells.append(_MISSING)
            else:
                enc = _encode_scalar(rec[col])
                if enc is None:
                    return DenseRenderResult(False, chosen, "", cols, len(records), reason="non_scalar_value")
                cells.append(enc)
        rows.append("\t".join(cells))
    return DenseRenderResult(True, "tsv", "\n".join(rows), cols, len(records))


def parse_dense_records(rendered: str, *, mode: Literal["kv", "kv_space", "tsv"]) -> list[dict[str, str | None]]:
    """Reverse :func:`render_dense_records` losslessly (values as ``str | None``)."""
    if mode not in ("kv", "kv_space", "tsv"):
        raise ValueError(f"unsupported dense mode: {mode!r}")
    if not rendered:
        return []
    lines = rendered.split("\n")
    if mode == "tsv":
        cols = [_unescape(c) for c in _split_unescaped(lines[0], "\t")]
        out: list[dict[str, str | None]] = []
        for row in lines[1:]:
            cells = _split_unescaped(row, "\t")
            if len(cells) != len(cols):
                raise ValueError(f"TSV column count mismatch: expected {len(cols)}, got {len(cells)}")
            rec: dict[str, str | None] = {}
            for col, raw in zip(cols, cells):
                present, value = _decode_cell(raw)
                if present:
                    rec[col] = value
            out.append(rec)
        return out

    sep = " " if mode == "kv_space" else "|"
    out_kv: list[dict[str, str | None]] = []
    for line in lines:
        rec = {}
        for pair in _split_unescaped(line, sep):
            parts = _split_unescaped(pair, "=")
            if len(parts) != 2:
                raise ValueError(f"invalid KV field: {pair!r}")
            key = _unescape(parts[0])
            present, value = _decode_cell(parts[1])
            if present:
                rec[key] = value
        out_kv.append(rec)
    return out_kv
