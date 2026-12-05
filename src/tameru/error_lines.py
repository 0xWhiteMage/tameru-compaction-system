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
_OUTCOME_STRUCTURED_LINE_RE = re.compile(r"^\s*[{\[]|<[A-Za-z]")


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


def _outcome_is_error_line(ln: str) -> bool:
    if _outcome_is_frame_line(ln) or _outcome_is_doc_link_line(ln):
        return False
    inert = _OUTCOME_INERT_ERROR_COUNT_RE if _OUTCOME_STRUCTURED_LINE_RE.search(ln) else _OUTCOME_INERT_ERROR_COUNT_PLAIN_RE
    return _OUTCOME_ERR_ANY_RE.search(inert.sub("", ln)) is not None
