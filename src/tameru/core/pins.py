"""Pin application and confidence caps — strangler S9c relocation.

Byte-identical move from compress_context: user-pin enforcement (block-text
occurrence counting and re-insertion) plus the confidence-cap ladder that
bounds how much trust a compression result may claim.
"""
from __future__ import annotations

import bisect
import contextvars
import copy
import unicodedata
import re
from typing import Any

from ..analysis.fingerprints import is_kubectl_status_line
from ..foundation.text import _norm_newlines, strip_ansi
from ..trust.trust_lines import _is_trust_risk_line
from .classify import _lead_ts_end
from .fingerprints import _FACT_KEY, _FACT_VALUE_ALNUM_RE, _fact_parts
from .folding import _ANSI_RE
from .protect_patterns import compile_pin_patterns
from .segment import _segment_blocks_memo


_PIN_LINE_BREAK_RE = re.compile(r"\r\n|\r|\n")
_PINNED_BLOCK_TEXTS: "contextvars.ContextVar[tuple[str, ...]]" = contextvars.ContextVar("tameru_pinned_block_texts", default=())
_CONTRA_TS_RE = re.compile(
    r"^\s*[\[(]?(?:"
    r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}"
    r"|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}"
    r"|\d{2}:\d{2}:\d{2}"
    r")"
)
# ``[ \t]*(?:(?:#|;|//|--)\s*)?`` merges what were two adjacent ``[ \t]*``
# runs around the optional comment marker: ``A*B?A*`` backtracks
# quadratically on space-padded lines, the grouped form does not. Same
# language — marker-absent still allows leading whitespace before the key.
_CONTRA_LONG_ASSIGN_RE = re.compile(
    rf"^[ \t]*(?:(?:#|;|//|--)[ \t]*)?(?P<key>{_FACT_KEY})[ \t]*(?:=>|->|=|:)[ \t]*(?P<value>\S[^\n]*)[ \t]*$"
)
_CONTRA_DATE_RE = re.compile(r"^\s*[\[(]?\d{4}-\d{2}-\d{2}(?![T ]\d)")
_CONTRA_LEVEL_KEYS = frozenset({
    "error", "warning", "warn", "fatal", "critical", "panic", "info", "debug",
    "trace", "level", "severity", "lvl",
})
def _output_value_contradictions(text: str) -> int:
    """Count output keys that survive with two or more distinct values.

    A compressed extract that carries both ``k: v1`` and ``k: v2`` for one
    normalised key is internally contradictory — one spelling is stale, and a
    reader cannot tell which. The count feeds only the reported confidence
    (never the output itself): contradiction is a reason to distrust the
    extract, not licence to rewrite it.

    The stream/state distinction is the timestamp: a line that opens with a
    timestamp (or log prefix) is an event row — repetition and variety are
    what streams do, so its key/value never testifies either way. An
    untimestamped assignment is a state snapshot: the same entity restated,
    so two spellings of one key are a redefinition history whose older value
    is simply wrong. Collapse-marker lines ("[×N] …", "[last] …") never
    testify either — the marker itself announces that other rows with other
    values exist.
    """
    values: dict[str, set[str]] = {}
    for ln in text.split("\n"):
        if ln.lstrip().startswith(("[\u00d7", "[last] ", "[first] ")):
            continue
        probe = ln if ln.isascii() else unicodedata.normalize("NFKC", ln)
        # Stream evidence needs a real log prefix — a time-of-day, not a bare
        # date: a date opening a line keys a record more often than it stamps
        # an event, so `2025-03-14 position: …` stays state evidence while
        # `2025-03-14T02:00:01Z …` does not.
        if _CONTRA_TS_RE.match(probe) is not None:
            continue
        # Only an anchored assignment testifies. An inline `key=value` lifted
        # out of prose (`the render completes (id=af123)`) is event metadata
        # or a citation — each row's id differs because each row is a
        # different event — never a restated setting. The delimiter precheck
        # is load-bearing twice over: rows without one cannot be assignments,
        # and the key charset includes spaces, so the anchored regex
        # backtracks quadratically on delimiter-free padded prose.
        if "=" not in probe and ":" not in probe and "->" not in probe:
            continue
        rest = probe[_lead_ts_end(probe):]
        if _CONTRA_LONG_ASSIGN_RE.match(rest) is None:
            continue
        parts = _fact_parts(ln)
        if parts is None:
            # _fact_parts caps the value at 400 chars; a longer anchored
            # assignment still testifies — the cap is a regex-safety bound,
            # not a statement that long settings cannot contradict.
            long = _CONTRA_LONG_ASSIGN_RE.match(rest)
            if long is None or _FACT_VALUE_ALNUM_RE.search(long.group("value")) is None:
                continue
            parts = (long.group("key"), long.group("value"))
        key = " ".join(parts[0].casefold().split())
        value = " ".join(parts[1].split())
        # Error evidence belongs to the key, never the value. A line whose
        # KEY is error-shaped is an event — each raise of one exception type
        # is a distinct occurrence (`ValueError: bad state 1` beside
        # `ValueError: bad state 2` is a stream doing what streams do), and a
        # logging-module severity head (`WARNING:root: …`) is a stream prefix.
        # Error TEXT in the value is the content of a restated setting:
        # `status: Permission denied` beside `status: Success` is exactly the
        # contradiction the scan exists for. Untimestamped stderr is the
        # common case in tool output, so the key/value placement of the
        # evidence is the whole distinction.
        head = key.split(":", 1)[0].split()[0] if key.split() else ""
        raw_head = parts[0].split(":", 1)[0].split()[0] if parts[0].split() else ""
        # A CamelCase `XxxError`/`XxxException` head is an exception class —
        # never a setting — so its rows are events even when the message is a
        # bare boolean (`AssertionError: True` beside `AssertionError: False`
        # are two test failures, not one redefined setting). Lowercase
        # error-shaped heads are ambiguous with snake_case settings, so for
        # them a boolean-literal value is setting-shaped and testifies:
        # `debug: false` beside `debug: true` is a redefined setting whose
        # key merely shares a name with a log level, while `error: timeout`
        # beside `error: refused` stays the stream it always was.
        # …but the class name is capitalized — `continueOnError` is a
        # camelCase setting that merely ends in `Error`, while
        # `ValueError`/`foo.ValueError` are raise sites.
        if re.match(r"^(?:\w+\.)*(?:[A-Z]\w*(?:Error|Exception)|Error|Exception)$", raw_head):
            continue
        boolean = value.casefold() in {
            "true", "false", "on", "off", "yes", "no", "enabled", "disabled",
        }
        if not boolean and (
            head in _CONTRA_LEVEL_KEYS
            or head.endswith("error")
            or head.endswith("exception")
        ):
            continue
        # A bare date opening the line is part of the key, not a stream
        # prefix: `2025-03-14 position` and `2025-03-15 position` are
        # different records of a dated series, while two spellings under
        # one date are the redefinition the scan exists for.
        date = _CONTRA_DATE_RE.match(probe)
        if date is not None:
            digits = re.search(r"\d{4}-\d{2}-\d{2}", date.group(0))
            key = " ".join((digits.group(0) + " " + key).split())  # type: ignore[union-attr]
        # A value carrying a further separated `key=value` field is a
        # multi-field event row (`order id=ORD-1 status=paid` parses the tail
        # as one value), not a scalar restatement of one entity — repetition
        # and variety are what such rows do, so they never testify. The
        # separator is whitespace or a comma, the field name word-shaped
        # (bracketed subscripts like `labels[region]` included), and the
        # equals sign may itself be spaced (`status = paid`). A value that is
        # one URL token testifies regardless: query strings carry `=`, `&`
        # and commas inside the single token (`https://x/?a=1,b=2`). The
        # scheme anchor is a real scheme — letter-first, scheme charset only —
        # or a multi-field row containing `://` (`id=ORD-1,url=https://x/`)
        # would pass the test and skip the exemption that row needs. A scalar
        # value written with a spaced comparison of its own (`filter =
        # price = 5`) is indistinguishable from a multi-field row at line
        # level and stays a documented conservative miss — the exclusion
        # asymmetry favours stream safety.
        if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://\S+$", value) and re.search(r"[\s,][\w.\-\[\]]{1,60}\s*=", value):
            continue
        values.setdefault(key, set()).add(value)
    return sum(1 for vals in values.values() if len(vals) > 1)
def _pin_line_parts(view_text: str) -> tuple[list[tuple[int, int]], list[str]]:
    """Split pin match views on caller-visible line breaks.

    A newline inside a terminal control string is control payload, not a row
    the caller sees. Keep the byte offsets unchanged for the caller's regex,
    but do not let that payload desynchronise the line-count alignment with
    the protected working copy.
    """
    escape_spans = (
        [match.span() for match in _ANSI_RE.finditer(view_text)] if "\x1b" in view_text else []
    )
    line_bounds = []
    logical_lines = []
    line_start = 0
    span_index = 0
    newline_matches = list(_PIN_LINE_BREAK_RE.finditer(view_text))
    newline_index = 0
    while newline_index < len(newline_matches):
        newline = newline_matches[newline_index]
        newline_start = newline.start()
        newline_end = newline.end()
        while span_index < len(escape_spans) and escape_spans[span_index][1] <= newline_start:
            span_index += 1
        if (
            span_index < len(escape_spans)
            and escape_spans[span_index][0] <= newline_start < escape_spans[span_index][1]
        ):
            newline_index += 1
            continue
        if newline.group() == "\r":
            cursor = newline_end
            while cursor < len(view_text):
                escape = _ANSI_RE.match(view_text, cursor)
                if escape is None:
                    break
                cursor = escape.end()
            if cursor < len(view_text) and view_text[cursor] == "\n":
                newline_end = cursor + 1
        line_bounds.append((line_start, newline_start))
        logical_lines.append(view_text[line_start:newline_start])
        line_start = newline_end
        newline_index += 1
        while newline_index < len(newline_matches) and newline_matches[newline_index].start() < newline_end:
            newline_index += 1
    line_bounds.append((line_start, len(view_text)))
    logical_lines.append(view_text[line_start:])
    return line_bounds, logical_lines
def _count_pin_block_occurrences(text: str, part: str) -> int:
    """Count occurrences of a whole pinned block at caller-visible line edges."""
    if not part:
        return 0
    count = 0
    pos = 0
    while True:
        pos = text.find(part, pos)
        if pos < 0:
            return count
        end = pos + len(part)
        line_end = end == len(text) or text[end] == "\n" or text.startswith("\r\n", end)
        if (pos == 0 or text[pos - 1] == "\n") and line_end:
            count += 1
        pos += 1
def _source_pin_texts(
    text: str, patterns: list[str] | None, recent: int, *, match_text: str | None = None
) -> list[str]:
    """Neutralized texts of the original blocks a caller pinned: the caller's floor,
    which no later reduction or summary may drop.

    ``text`` is the working copy whose forged markers were neutralized, while
    pins are caller-authored patterns and must match the caller-visible
    ``match_text``. Neutralization preserves line positions but can move block
    boundaries, so pins are carried over by line span. Rendering strips ANSI
    control bytes, so the returned block does too: pin-loss verification must
    compare the same emitted spelling rather than fail open on color bytes.
    """
    if not patterns and not recent:
        return []
    blocks = _segment_blocks_memo(text.split('\n'))
    expressions = compile_pin_patterns(patterns)
    if expressions is None:
        return [text]
    pinned: set[int] = set()
    if match_text is not None:
        work_lines = text.split('\n')
        # Pins are block-local: selection has always applied them to one block
        # at a time, so ``^`` and ``$`` mean that block's edges. Neutralization
        # can change a line's structural shape (for example an ASCII bracketed
        # line no longer reads as a JSON/INI opener), so block ids need not
        # denote the same line span in the two walks. Segment the
        # caller-visible lines into their own blocks and evaluate the caller's
        # unchanged regex there, then carry each hit back by line-span overlap.
        # This avoids rewriting regex escapes: a
        # CR-authored pin can match the raw payload while an LF-authored pin
        # can match the newline-normalized rendering. Match the two
        # representations the payload genuinely has here: its raw decoded
        # spelling, the ANSI-free spelling a terminal user reads, and their
        # newline-normalized renderings. Do not synthesize other newline
        # dialects: ``.`` matches a bare CR even though it rejects LF, so a
        # synthetic CR view would invent matches the caller's regex does not
        # license. Likewise, never rewrite the regex itself.
        match_views = []
        for view in (match_text, strip_ansi(match_text)):
            for candidate in (view, _norm_newlines(view)):
                if candidate not in match_views:
                    match_views.append(candidate)
        pinned = set()
        if expressions:
            protected_starts = [block['start'] for block in blocks]
            for view_text in match_views:
                line_bounds, logical_lines = _pin_line_parts(view_text)
                if len(line_bounds) != len(work_lines):
                    continue
                # Anchor the regex in the caller-visible block, then carry the
                # hit across by line span: neutralization can split or merge
                # the protected blocks the engine later emits.
                for view_block in _segment_blocks_memo(logical_lines):
                    start = line_bounds[view_block['start']][0]
                    end = line_bounds[view_block['end']][1]
                    if not any(expr.search(view_text[start:end]) for expr in expressions):
                        continue
                    pos = bisect.bisect_right(protected_starts, view_block['end']) - 1
                    while pos >= 0 and blocks[pos]['end'] >= view_block['start']:
                        pinned.add(blocks[pos]['id'])
                        pos -= 1
    else:
        pinned = {block['id'] for block in blocks
                  if any(expr.search(block['text']) for expr in expressions)}
    if recent and blocks:
        pinned.add(blocks[0]['id'])
        pinned.update(block['id'] for block in blocks[-recent:])
    return [strip_ansi(block['text']) for block in blocks if block['id'] in pinned]
def _error_retention(original: str, compressed: str) -> tuple[int, int]:
    from ..analysis.fingerprints import error_fingerprints as _analysis_error_fingerprints
    """(kept, total) of the original's error fingerprints (error heads) that the compressed text still holds.
    Trust-risk lines are never a fingerprint to keep."""
    want = {
        fp
        for fp, example in _analysis_error_fingerprints(original, status_row_pred=is_kubectl_status_line).items()
        if not _is_trust_risk_line(example)
    }
    if not want:
        return 0, 0
    have = set(_analysis_error_fingerprints(compressed, status_row_pred=is_kubectl_status_line))
    return len(want & have), len(want)
_CONF_CAP_STRUCTURAL = 0.95
_CONF_CAP_ANCHORED = 0.95
_CONF_CAP_DERIVED = 0.69
_CONF_NO_ERRORS_STRUCTURAL = 0.75  # a fold that only counts repeats, in text with no error to lose
_CONF_NO_ERRORS_ANCHORED = 0.5
_CONF_CAP_NONE = 0.5
def _compute_confidence(
    *,
    basis: str,
    compressed: str,
    fail_open: bool,
    original: str,
    recall: float,
) -> float:
    """The confidence a result reports, by what the objective rests on.

    ``lexical`` / ``tool_call``: the selection's recall over the keys the text contains.
    ``structural`` / ``anchored``: error-fingerprint and error-head retention. ``derived``:
    the same, capped below 0.7, and never the recall of the derived terms themselves. ``cross_lingual`` /
    ``none``: capped at 0.5. A fail-open result keeps the recall it was given (it returns the original)."""
    if fail_open:
        return recall
    # A contradictory extract caps every basis, and the cap must live here
    # rather than at one call site: the error-anchored rebase re-derives the
    # confidence from error retention alone, so a contradiction a probe
    # compression already capped would otherwise re-emerge at full confidence
    # when the probe result is reused.
    contradictory = bool(_output_value_contradictions(compressed))
    if basis in ("lexical", "tool_call"):
        return min(recall, 0.5) if contradictory else recall
    if basis in ("structural", "anchored", "derived"):
        kept, total = _error_retention(original, compressed)
        if basis == "structural":
            conf = _CONF_NO_ERRORS_STRUCTURAL if not total else min(_CONF_CAP_STRUCTURAL, kept / total)
        elif basis == "anchored":
            conf = _CONF_NO_ERRORS_ANCHORED if not total else min(_CONF_CAP_ANCHORED, kept / total)
        else:
            conf = _CONF_NO_ERRORS_ANCHORED if not total else min(_CONF_CAP_DERIVED, kept / total)
        return min(conf, 0.5) if contradictory else conf
    return min(min(_CONF_CAP_NONE, recall), 0.5) if contradictory else min(_CONF_CAP_NONE, recall)
def _apply_pins(
    *,
    pin_patterns: Any,
    pin_recent: Any,
    scored: Any,
) -> Any:
    """Boost and mark the blocks that pin_patterns or pin_recent protect from dropping (mutates ``scored``). Returns ``pin_recent_ids``."""
    # v0.10.0 (G2, KVzip sink semantics): pinned blocks are exempt from
    # dropping in every selector path. Applied by boosting score and marking;
    # the floor/important/needle paths all respect score, and trust-risk is
    # bypassed for pins (a caller-pinned line outranks injection heuristics).
    if pin_patterns:
        _pin_res = compile_pin_patterns(pin_patterns)
        # Match whole neutralized pinned source blocks (or a larger block that
        # contains one intact). Individual lines repeat across unrelated
        # tracebacks and log records, so line membership alone over-pins;
        # inverse-normalizing arbitrary fullwidth caller text would likewise
        # make an ASCII pin match text it never matched. Index the first line
        # once: a containing block must start the pinned source block at one of
        # its own line boundaries, and a broad pin must not multiply every
        # scored block by every pinned block.
        pinned_texts = tuple(dict.fromkeys(_PINNED_BLOCK_TEXTS.get()))
        exact_pinned_texts = set(pinned_texts)
        by_first_line: dict[str, list[str]] = {}
        for part in pinned_texts:
            by_first_line.setdefault(part.split("\n", 1)[0], []).append(part)
        for b in scored:
            text = b["text"]
            pinned_block_hit = text in exact_pinned_texts
            if not pinned_block_hit and pinned_texts:
                candidates = {
                    part
                    for line in text.split("\n")
                    for part in by_first_line.get(line, ())
                    if len(part) < len(text)
                }
                bounded_text = "\n" + text + "\n"
                pinned_block_hit = any("\n" + part + "\n" in bounded_text for part in candidates)
            if _pin_res is None or pinned_block_hit or any(rx.search(text) for rx in _pin_res):
                b["score"] = max(b["score"], 999.0)
                b["pinned"] = True

    # JEV-style positional pinning: the opening block and the newest N
    # blocks are unconditional keeps — the caller's working-context floor.
    # Same trust semantics as pin_patterns: pins outrank drop and risk paths.
    pin_recent_ids: set[int] = set()
    if pin_recent and scored:
        pin_recent_ids = {scored[0]["id"]}
        pin_recent_ids.update(b["id"] for b in scored[-pin_recent:])
        for b in scored:
            if b["id"] in pin_recent_ids:
                b["score"] = max(b["score"], 999.0)
                b["pinned"] = True
    return pin_recent_ids
