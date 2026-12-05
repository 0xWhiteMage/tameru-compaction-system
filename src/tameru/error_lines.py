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


def _outcome_field_in_structure(ln: str, pos: int) -> bool:
    """True when the field at ``pos`` belongs to a recognisable JSON object or XML
    tag: a JSON key sits inside braces that are still open at the field's position
    and directly follows the opening brace or a comma of that object, and an XML
    attribute follows a tag-opening bracket that starts a tag name."""
    depth = 0
    i = pos - 1
    json_open = -1
    while i >= 0:
        ch = ln[i]
        if ch == "}":
            depth += 1
        elif ch == "{":
            if depth == 0:
                json_open = i
                break
            depth -= 1
        i -= 1
    if json_open >= 0:
        j = pos - 1
        while j > json_open and ln[j] in " \t\"\'":
            j -= 1
        if ln[j] in "{,":
            return True
    j = pos - 1
    while j >= 0 and ln[j] not in "<>":
        j -= 1
    return j >= 0 and ln[j] == "<" and j + 1 < len(ln) and ln[j + 1].isalpha()


def _outcome_strip_inert_counts(ln: str) -> str:
    def repl(m: "re.Match[str]") -> str:
        if _outcome_field_in_structure(ln, m.start()):
            return ""
        if _OUTCOME_INERT_ERROR_COUNT_PLAIN_RE.match(ln, m.start()):
            return ""
        return m.group(0)

    return _OUTCOME_INERT_ERROR_COUNT_RE.sub(repl, ln)


def _outcome_is_error_line(ln: str) -> bool:
    if _outcome_is_frame_line(ln) or _outcome_is_doc_link_line(ln):
        return False
    return _OUTCOME_ERR_ANY_RE.search(_outcome_strip_inert_counts(ln)) is not None
