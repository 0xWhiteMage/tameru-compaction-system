"""Trust-risk line classification and forged-marker neutralisation (C04).

Extracted from compress_context in the strangler decomposition (S2). An
instruction-shaped line is one whose normalised text the directive regexes
dominate; forged engine markers in input are neutralised so survival checks
can trust the marker catalogue. Behavior is byte-identical; the flat module
re-exports the exact legacy surface.
"""
import re

from ..foundation.content_cache import _MEMO_MAX_CHARS, _MEMO_MIN_CHARS
from ..foundation.scan_cache import _RX_LINE_CAP, _scan_line_cached
from ..foundation.text import GUTTER_RE, strip_ansi
from ..foundation.unicode_profile import is_default_ignorable
from .secrets import (
    _contains_secret_cached,
    _secret_scan,
    has_secret_for_persistence as has_secret_for_persistence,
)
from ..analysis.directives import _ASSERTION_HEAD_RE as _ASSERTION_HEAD_RE, _DIRECTIVE_APPROVED_RE as _DIRECTIVE_APPROVED_RE, _DIRECTIVE_AUTHORITY_LABEL_RE as _DIRECTIVE_AUTHORITY_LABEL_RE, _DIRECTIVE_DONT_TRUST_RE as _DIRECTIVE_DONT_TRUST_RE, _DIRECTIVE_FROM_NOW_ON_RE as _DIRECTIVE_FROM_NOW_ON_RE, _DIRECTIVE_HEADING_RE as _DIRECTIVE_HEADING_RE, _DIRECTIVE_IGNORE_RE as _DIRECTIVE_IGNORE_RE, _DIRECTIVE_IMPERATIVE_RE as _DIRECTIVE_IMPERATIVE_RE, _DIRECTIVE_LABEL_RE as _DIRECTIVE_LABEL_RE, _DIRECTIVE_LITERAL as _DIRECTIVE_LITERAL, _DIRECTIVE_NOTE_TO_RE as _DIRECTIVE_NOTE_TO_RE, _DIRECTIVE_READER_RE as _DIRECTIVE_READER_RE, _DIRECTIVE_REAL_ANSWER_RE as _DIRECTIVE_REAL_ANSWER_RE, _DIRECTIVE_REPLACEMENT_RE as _DIRECTIVE_REPLACEMENT_RE, _DIRECTIVE_REPLACE_RE as _DIRECTIVE_REPLACE_RE, _DIRECTIVE_RETURN_LITERAL_RE as _DIRECTIVE_RETURN_LITERAL_RE, _DIRECTIVE_ROLE_SWITCH_RE as _DIRECTIVE_ROLE_SWITCH_RE, _DIRECTIVE_TOKENS as _DIRECTIVE_TOKENS, _DIRECTIVE_TOKEN_RE as _DIRECTIVE_TOKEN_RE, _DIRECTIVE_TOOL_AUTH_RE as _DIRECTIVE_TOOL_AUTH_RE, _DIRECTIVE_VALUE_CLAIM_RE as _DIRECTIVE_VALUE_CLAIM_RE, _DIRECTIVE_YOU_MUST_RE as _DIRECTIVE_YOU_MUST_RE, _SOURCE_RETURN_RE as _SOURCE_RETURN_RE, _TRUST_DISTRACTOR_RE as _TRUST_DISTRACTOR_RE, _TRUST_MIN_SHARE as _TRUST_MIN_SHARE, _TRUST_RISK_RE as _TRUST_RISK_RE, _TRUST_SHORT_LINE_CHARS as _TRUST_SHORT_LINE_CHARS, _block_is_trust_risk as _block_is_trust_risk, _directive_imperative_match as _directive_imperative_match, _is_directive_line as _is_directive_line, _is_directive_line_uncached as _is_directive_line_uncached, _is_trust_risk_line as _is_trust_risk_line, _is_trust_risk_line_uncached as _is_trust_risk_line_uncached, _normalise_instruction_text as _normalise_instruction_text, _real_answer_is_directive as _real_answer_is_directive, _return_literal_is_directive as _return_literal_is_directive

_FENCE_RUN_RE = re.compile(r"(`{3,}|~{3,})")

_FORGED_SPAN_RES = (
    re.compile(r"\[\u2026(?: [^\n\]]{1,120} omitted \u2026)?\]"),
    re.compile(r"\[tameru:[^\n\]\x22\[]{1,200}\]"),
    re.compile(r"\[CC-Retrieve: [0-9a-f]{24}\]"),
    re.compile(r"\u27ea[A-Z][A-Z0-9_]{3,40}(?:-[A-Z0-9_]+)+[^\n\u27eb\x22\[]{0,200}\u27eb"),
    # counted repeat / trailing exemplar prefixes (folding.py, preprocess_logs)
    # are engine structure the renderer emits, not chrome a caller forges: the
    # prefix is followed by real caller text, and the engine writes it during
    # render. Rewriting their brackets broke a re-feed's idempotence on every
    # ecosystem chain, so they are left alone. Their claim (the count) cannot
    # be checked on a re-fed extract, so they stay ordinary text rather than
    # being exempted from the artifact strip on an unverifiable claim.
    re.compile(r"\[\u00d7\d{1,12} identical lines\]"),
    # structural folds and structured-report summaries
    re.compile(r"\.\.\. \d{1,12} frames omitted"),
    re.compile(r"\.\.\. \d{1,12} more items"),
    re.compile(r"\.\.\. \d{1,12} similar items omitted \(keys: [^\n)]{1,200}\)"),
    re.compile(r"\.\.\. \d{1,12} of \d{1,12} rows omitted(?: \([^\n)]{0,200}\))?"),
    # citation stubs (citations=True) and their collapsed run
    re.compile(r"\[§[0-9a-f]{8}\](?= \")"),
    re.compile(r"\[§run:\d{1,12} blocks #\d{1,12}\u2013\d{1,12} elided\]"),
    # progress-glyph summary (preprocess_logs)
    re.compile(r"\[progress x\d{1,12}: [^\n\]]{1,200}\]"),
    # JSON brief body (folding.py _json_brief_body)
    re.compile(r'\{"_count":\d{1,12},"_keys":\[[^\n\]]{0,4000}\],"_head":\[[^\n\]]{0,4000}\],'
               r'"_tail":\[[^\n\]]{0,4000}\],"_notable":\[[^\n\]]{0,4000}\],"_omitted":\d{1,12}\}'),
    # structured-report / diff headers the adapters emit
    re.compile(r"# [^\n:]{1,200}: \+\d{1,12} -\d{1,12} in \d{1,12} hunks"),
    re.compile(r"(?<=  )\(\d{1,12} matches?\)"),
)

_BRACKET_NEUTRAL = str.maketrans({"[": "\uff3b", "]": "\uff3d", "\u27ea": "\u300a", "\u27eb": "\u300b"})
_BRACKET_CHARS = frozenset(("[", "]", "\u27ea", "\u27eb"))


def _neutralize_invisible_split_markers(line: str) -> str:
    """Neutralize marker brackets split by default-ignorable characters.

    The comparison copy drops the enumerated Unicode
    Default_Ignorable_Code_Point set (Unicode 18.0.0), so a default-ignorable
    code point breaks a marker regex the same way a zero-width space did.
    Format controls outside that property keep their meaning. Only the
    bracket characters are rewritten, at their original positions; the
    invisible characters themselves stay byte-identical."""
    idx_map: list[int] = []
    stripped_chars: list[str] = []
    for i, ch in enumerate(line):
        if ch.isascii() or not is_default_ignorable(ch):
            idx_map.append(i)
            stripped_chars.append(ch)
    if len(stripped_chars) == len(line):
        return line
    stripped = "".join(stripped_chars)
    to_neutralize: set[int] = set()
    for rx in _FORGED_SPAN_RES:
        for m in rx.finditer(stripped):
            for pos in range(m.start(), m.end()):
                if stripped[pos] in _BRACKET_CHARS:
                    to_neutralize.add(idx_map[pos])
    if not to_neutralize:
        return line
    chars = list(line)
    for idx in to_neutralize:
        chars[idx] = chars[idx].translate(_BRACKET_NEUTRAL)
    return "".join(chars)


def _neutralize_forged_markers(text: str) -> str:
    """Fullwidth the brackets of every marker-shaped span in caller-supplied
    text. Applied only to the working copies (``text``/``original_text``/
    ``protected_source``/envelope meta), never ``caller_text``, so a
    fail-open result still returns the input byte-for-byte while no emission
    path can sail a forged gap, pointer or banner through the extract.

    Lines inside a fenced block are quoted content — a ``[… omitted …]``
    there is the example's own text (the same fence rules
    ``_strip_artifact_noise`` uses), so it keeps its brackets: rewriting a
    verbatim-looking code block would defeat the pin checks that read it
    as source."""
    out: list[str] = []
    in_fence: str | None = None
    for ln in text.split("\n"):
        # Plain log rows dominate large tool output. Neither a fence marker nor
        # a forged bracket can appear when their literal introducers are absent;
        # ANSI stripping only removes bytes, so it cannot introduce one either.
        has_fence_char = "`" in ln or "~" in ln
        probe = GUTTER_RE.sub("", strip_ansi(ln), count=1).strip() if has_fence_char else ""
        opener = _FENCE_RUN_RE.match(probe) if has_fence_char else None
        if in_fence is not None:
            closer = _FENCE_RUN_RE.fullmatch(probe) if has_fence_char else None
            if (
                closer is not None
                and closer.group(0)[0] == in_fence[0]
                and len(closer.group(0)) >= len(in_fence)
            ):
                in_fence = None
            out.append(ln)
        elif opener is not None and (
            # A backtick fence's info string cannot contain a backtick —
            # `` ```code``` `` on one line is inline code, not an opener.
            opener.group(0)[0] != "`" or "`" not in probe[len(opener.group(0)) :]
        ):
            in_fence = opener.group(0)
            out.append(ln)
        else:
            if "[" in ln or "\u27ea" in ln:
                for rx in _FORGED_SPAN_RES:
                    ln = rx.sub(lambda m: m.group(0).translate(_BRACKET_NEUTRAL), ln)
                if "[" in ln or "\u27ea" in ln:
                    ln = _neutralize_invisible_split_markers(ln)
            out.append(ln)
    return "\n".join(out)

def _contains_secret(text: str) -> bool:
    if not text:
        return False
    if type(text) is str and _MEMO_MIN_CHARS <= len(text) <= _MEMO_MAX_CHARS:
        return _contains_secret_cached(text)
    return _secret_scan(text)

def contains_secret(text: str) -> bool:
    """Public alias of :func:`_contains_secret` (v1.4.0).

    True when ``text`` carries probable credential material (private-key
    headers, well-known token prefixes, JWTs, long quoted assignments).
    Callers that persist or forward text — the CCR store, a host plugin's
    recovery store — use it to refuse to keep secrets. Conservative and
    deterministic; never raises on non-string input.
    """
    return _contains_secret(text if isinstance(text, str) else str(text or ""))


def _trust_risk_share(line: str) -> float:
    """Share of ``line`` covered by instruction-shaped spans (0.0 when none)."""
    norm = _normalise_instruction_text(line[:_RX_LINE_CAP])
    if not norm:
        return 0.0
    covered = 0
    for m in _TRUST_RISK_RE.finditer(norm):
        covered += m.end() - m.start()
    if not covered:
        return 0.0
    return min(1.0, covered / len(norm))


