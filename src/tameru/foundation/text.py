"""Text primitives shared across the engine: normalisation, ANSI stripping,
sentence and CJK-edge splitting, and the fast-accounting translation tables.

Layer-0 code: stdlib only, no engine imports.
"""

import re

import unicodedata


GUTTER_RE = re.compile(r"^\s*\d+(?:\t|\||:[ \t])")
"""Line-number gutter prefix: ``N	`` (cat -n), ``N|`` (Hermes read_file),
``N: `` — a text-scanning primitive shared by the format adapters and the
trust screen (single-sourced in foundation since both layers strip gutters)."""


_FAST_ACCOUNTING_PUNCT = frozenset("§…×–—“”‘’")


_FAST_ACCOUNTING_DELETE = {ord(ch): None for ch in _FAST_ACCOUNTING_PUNCT}


_ANSI_RE = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b\x18\x1a]*(?:\x07|\x1b\\|[\x18\x1a])"
)


def strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text)


_SENTENCE_BREAK_RE = re.compile(
    r"(?<=[^\W\d_][.!?\u2026])[\"'\u201d\u2019)\]]*\s+(?=\S)"
    r"|(?<=[\u3002\uff01\uff1f])\s*(?=\S)"
    r"|(?<=[\u0964\u0965\u061f\u06d4])\s+(?=\S)"
    r"|(?<=[\u0e01-\u0e4e])\s+(?=[\u0e01-\u0e4e])"
)


def _split_prose_sentences(lines: list[str]) -> list[str]:
    """Put each sentence of a long multi-sentence prose line on its own line, separated by blank lines, so each sentence is its own block for the prose brief. Lossless apart from the whitespace between sentences."""
    out = None
    for index, line in enumerate(lines):
        if len(line) >= 120:
            parts = [part for part in _SENTENCE_BREAK_RE.split(line.strip()) if part]
            if len(parts) >= 3:
                if out is None:
                    out = lines[:index]
                indent = line[: len(line) - len(line.lstrip())]
                for part_index, part in enumerate(parts):
                    if part_index:
                        out.append("")
                    out.append(indent + part)
                continue
        if out is not None:
            out.append(line)
    return lines if out is None else out


def _nfkc(text: str) -> str:
    """NFKC of ``text`` (identity on ASCII). Classifiers, fingerprints and term extraction read this view, so a
    full-width ``ＥＲＲＯＲ：`` is the ``ERROR:`` it looks like; the output is always the raw slices."""
    return text if text.isascii() else unicodedata.normalize("NFKC", text)


_CJK_EDGE_RE = re.compile(
    r"(?<=[A-Za-z0-9_./\-])(?=[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\uac00-\ud7a3\U00020000-\U0002fa1f])"
    r"|(?<=[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\uac00-\ud7a3\U00020000-\U0002fa1f])(?=[A-Za-z0-9_./\-])"
)


def _split_cjk_edges(text: str) -> str:
    """A space between an ASCII identifier and the CJK text glued to it (``test_auth.py为什么``), so the identifier
    is one term and the CJK units are others. ASCII and CJK-free text is returned untouched."""
    if text.isascii():
        return text
    return _CJK_EDGE_RE.sub(" ", text)


_DIGITS_RE = re.compile(r"\d+")


def _prose_key(text: str) -> str:
    """Repeat key: NFKC-normalised, digit runs -> '#', lowercased, whitespace collapsed, first 2000 chars."""
    return " ".join(_DIGITS_RE.sub("#", unicodedata.normalize("NFKC", text[:2000]).lower()).split())


def _norm_newlines(text: str) -> str:
    return str(text or "").replace("\r\n", "\n").replace("\r", "\n")
