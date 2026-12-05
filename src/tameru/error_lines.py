"""Shared failure-line classification for outcome evidence and row adapters."""
from __future__ import annotations

import re

_OUTCOME_ERR_NEAR_RE = re.compile(
    r"(?i)(?:\(error\)|\bERROR\b|\berror[ s:]|fail(?:ed|ure)?"
    r"|\bwarn(?:ing)?[ s:]|\bnot[ _]found\b"
    r"|\b(?:panic|fatal|bug|denied|refused|unreachable|flooding|lockup|corrupt|"
    r"critical|overrun\w*|exceed\w*|dropp\w*|destroy\w*|reject\w*|stale)\b"
    r"|(?-i:\bALARM\b))"
)
_OUTCOME_ANOMALY_RE = re.compile(r"\?\?\?|!\w[\w -]{1,30}!")
_OUTCOME_ERR_ANY_RE = re.compile(
    _OUTCOME_ERR_NEAR_RE.pattern + "|" + _OUTCOME_ANOMALY_RE.pattern
)
_OUTCOME_INERT_ERROR_COUNT_RE = re.compile(
    r"(?i)(?<![\w])(?P<kq>[\"'])?(?:\w+[_.-])?(?:errors?|warnings?|failures?|failed|exceptions?)[\"']?"
    r"\s*[:=]\s*(?P<ivq>[\"'])?(?:[+-]?0+(?:\.0+)?(?:[eE][+-]?\d+)?(?![\w]|\.\d)|(?:false|null)(?(ivq)(?P=ivq))(?=\s*(?:$|(?(kq)[}\]]|(?!))|(?(ivq)/?>|(?!))|(?(kq),\s*[\"'][\w@$+.-]+[\"']\s*:|(?!)))|\s+#))\s*,?"
)
_OUTCOME_INERT_ERROR_COUNT_PLAIN_RE = re.compile(
    r"(?i)(?<![\w])(?P<kq>[\"'])?(?:\w+[_.-])?(?:errors?|warnings?|failures?|failed|exceptions?)[\"']?"
    r"\s*[:=]\s*(?P<ivq>[\"'])?(?:[+-]?0+(?:\.0+)?(?:[eE][+-]?\d+)?(?![\w]|\.\d)|(?:false|null)(?(ivq)(?P=ivq))(?=\s*$|\s+#))\s*,?"
)
_OUTCOME_STRUCTURED_LINE_RE = re.compile(r"[{\[]|<[A-Za-z]")


_OUTCOME_FRAME_EDGE_CHARS = frozenset("-=*_+#~")
_OUTCOME_DOC_LINK_WORD_RE = re.compile(r"(?i)^(?:docs?|see also|ref(?:erence)?|link)\s*:")


def _outcome_is_frame_line(ln: str) -> bool:
    """True when the first and last three non-whitespace characters are frame
    glyphs and the two edges do not overlap."""
    stripped = ln.strip()
    return (
        len(stripped) >= 6
        and all(ch in _OUTCOME_FRAME_EDGE_CHARS for ch in stripped[:3])
        and all(ch in _OUTCOME_FRAME_EDGE_CHARS for ch in stripped[-3:])
    )


def _outcome_is_doc_link_line(ln: str) -> bool:
    text = ln.lstrip()
    dashes = 0
    while dashes < len(text) and text[dashes] == "-" and dashes < 3:
        dashes += 1
    text = text[dashes:].lstrip()
    return _OUTCOME_DOC_LINK_WORD_RE.match(text) is not None


def _outcome_structure_map(ln: str) -> "tuple[bytearray, bytearray]":
    """Per-position flags for JSON-object and XML-tag containment from one forward
    pass, so each inert-count match is decided in constant time. Tag scanning is
    quote-aware: a ``>`` inside an attribute value does not close the tag."""
    n = len(ln)
    in_brace = bytearray(n + 1)
    in_tag = bytearray(n + 1)
    depth = 0
    tag = False
    quote = ""
    for i, ch in enumerate(ln):
        in_brace[i] = 1 if depth > 0 else 0
        in_tag[i] = 1 if tag else 0
        if tag:
            if quote:
                if ch == quote:
                    quote = ""
            elif ch in "\"'":
                quote = ch
            elif ch == ">":
                tag = False
        else:
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth = max(0, depth - 1)
            elif ch == "<" and i + 1 < n and ln[i + 1].isalpha():
                tag = True
    return in_brace, in_tag


def _outcome_field_in_structure(ln: str, pos: int, in_brace: "bytearray", in_tag: "bytearray") -> bool:
    """True when the field at ``pos`` belongs to a recognisable JSON object or XML
    tag: a JSON key sits inside braces open at its position and directly follows
    the object's own opening brace or comma, and an XML attribute sits inside a tag."""
    if in_brace[pos]:
        j = pos - 1
        while j >= 0 and ln[j] in " \t\"\'":
            j -= 1
        if j >= 0 and ln[j] in "{,":
            return True
    return bool(in_tag[pos])


def _outcome_strip_inert_counts(ln: str) -> str:
    in_brace, in_tag = _outcome_structure_map(ln)

    def repl(m: "re.Match[str]") -> str:
        if _outcome_field_in_structure(ln, m.start(), in_brace, in_tag):
            return ""
        if _OUTCOME_INERT_ERROR_COUNT_PLAIN_RE.match(ln, m.start()):
            return ""
        return m.group(0)

    return _OUTCOME_INERT_ERROR_COUNT_RE.sub(repl, ln)


def _outcome_is_error_line(ln: str) -> bool:
    if _outcome_is_frame_line(ln) or _outcome_is_doc_link_line(ln):
        return False
    return _OUTCOME_ERR_ANY_RE.search(_outcome_strip_inert_counts(ln)) is not None
