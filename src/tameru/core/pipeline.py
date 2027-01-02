"""Pipeline core — strangler S9 inversion.

Byte-identical relocation of the compression pipeline orchestration from
compress_context: entry points, anchor machinery, query plumbing, summary
machinery, preprocess entries, render/recall drivers and the compression
implementation itself. compress_context remains as the flat re-export shim.
"""
from __future__ import annotations

import bisect
import collections
import contextvars
import dataclasses
import functools
import hashlib
import itertools
import json
import math
import os
import re
import time
import unicodedata
import warnings

from dataclasses import (
    asdict,
    dataclass,
    field,
    replace,
)
from pathlib import (
    Path,
)
from typing import (
    Any,
    Callable,
    Iterable,
    Optional,
)
from ..agent_formats import (
    _env_is_sensitive,
    _env_match,
    _grep_parse_line,
    _GROUPED_GREP_ROW_RE,
    _grep_line_ref_query_spellings,
    apply_agent_adapters,
    malformed_numeric_agent_row,
    detect_grep_lines,
    detect_test_runner,
    detect_unified_diff,
    is_numbered_code,
    preprocess_test_output,
    rejects_table,
)
from ..formats.detectors import (
    _GROUPED_GREP_ANY_MARKER_RE,
    _GROUPED_GREP_BARE_MARKER_RE,
    _GROUPED_GREP_COUNT_RE,
    _MALFORMED_GROUPED_GREP_ROW_RE,
)
from ..analysis.fingerprints import (
    _BRACKET_DENORM,
    _COUNT_PREFIX_RE,
    _FINGERPRINT_CAP,
    _RX_LINE_CAP,
    _error_fp,
    _is_error_line,
    is_kubectl_status_line,
)
from ..analysis.mask import (
    mask_template,
)
from ..analysis.terms import (
    _PATH_RE,
    _extract_entities,
    _extract_terms,
    _is_filler_query,
    _query_hit_terms as _query_hit_terms,
    _term_test,
    _topic_terms,
)
from ..formats.profiles import (
    industrial_preprocess,
    profile_input,
)
from ..foundation.content_cache import (
    CACHE as _CONTENT,
    _MEMO_MAX_CHARS,
    _MEMO_MIN_CHARS,
    content_memo,
)
from ..foundation.gap_kind import (
    call_gap_marker,
)
from ..foundation.limits import (
    IndustrialLimits,
)
from ..foundation.scan_cache import (
    _begin_scan_cache,
    _end_scan_cache,
)
from ..foundation.text import (
    _DIGITS_RE,
    _norm_newlines,
    _split_prose_sentences,
    strip_ansi,
)
from ..foundation.unicode_profile import (
    unicode_safety_counts,
)
from ..foundation.version import (
    ENGINE_VERSION,
)
from ..structured_reports import (
    REPORT_FORMATS,
    loads_for_rewrite,
)
from ..trust.secrets import (
    _secret_scan,
    redact_secrets_in,
)
from ..trust.trust_lines import (
    _DIRECTIVE_APPROVED_RE,
    _DIRECTIVE_AUTHORITY_LABEL_RE,
    _DIRECTIVE_DONT_TRUST_RE,
    _DIRECTIVE_LABEL_RE,
    _DIRECTIVE_NOTE_TO_RE,
    _DIRECTIVE_ROLE_SWITCH_RE,
    _DIRECTIVE_TOOL_AUTH_RE,
    _FENCE_RUN_RE,
    _TRUST_RISK_RE,
    _contains_secret,
    _directive_imperative_match,
    _block_is_trust_risk,
    _is_directive_line,
    _is_trust_risk_line,
    _neutralize_forged_markers,
    _normalise_instruction_text,
)
from .accounting import (
    _build_receipt,
    _log_error_retention,
    _receipt_hashes,
    _write_audit_log,
)
from .classify import (
    _REDIS_LINE_RE,
    _SYSLOG_PREFIX_RE,
    _WARN_LEVEL_RE,
    _is_build_noise_line,
    _is_frame_line,
    _is_framework_frame,
    _is_progress_bar,
    _is_trace_line,
    _is_weak_failure_line,
    _lead_ts_end,
    classify_line,
)
from .fingerprints import (
    _FACT_OFF,
    _block_fingerprint,
    _dup_fp,
    _fact_lines_uncached,
    _fact_protected_set as _fact_protected_set,
    _fact_summary_lines,
    _log_fingerprint,
)
from .folding import (
    fold_lossless,
    json_brief,
)
from .gates import (
    distinctive_query_terms,
    query_has_distinctive_selectors,
    query_profile,
)
from .legacy_ccr import (
    CCR_MAX_CLOCK_SKEW_SECONDS,
    DEFAULT_CCR_DIR,
    ToolPayload,
    _CCR_HASH_RE,
    _CCR_POINTER_RE,
    _ccr_metadata,
    _ccr_original,
    _ccr_store,
    _finalize_result_text_and_ccr,
    _read_ccr_record,
    unwrap_tool_payload,
)
from .lexical_verify import (
    _CRITICAL_ERROR_RE,
    _critical_kept,
    _evidence_blob,
    _match_fold,
    _verify_and_adjust_risk,
)
from .pins import (
    _PIN_LINE_BREAK_RE,
    _PINNED_BLOCK_TEXTS,
    _apply_pins,
    _compute_confidence,
    _count_pin_block_occurrences,
    _output_value_contradictions,
    _source_pin_texts,
)
from .preprocess.json import (
    _compact_json,
    _is_json_document,
    _json_lines_parse,
    _preprocess_json,
    preprocess_json,
)
from .preprocess.quotes import (
    _GUTTER_RE,
)
from .preprocess.records import (
    preprocess_flat_records,
)
from .protect_patterns import (
    compile_pin_patterns,
)
from .render import (
    _FLAGGED_BLOCK_WITHHELD,
    _inlines_short,
    _render,
    _render_block_order,
    _span_chars,
)
from .restoration import (
    _ERR_PROTECTED,
    _OUTCOME_PROTECTED,
    _PINNED_LINES,
    _apply_fact_floor,
    _restore_facts,
)
from .scans import (
    _TEST_FILE_NOISE_RE,
    _outcome_lines,
    _stream_break_lines,
    _template_long_enough,
)
from .scoring import (
    _MEMO_MAX_QUERY_CHARS,
    _SCORED,
    _score_blocks_memo,
    _soft_has,
)
from .segment import (
    _estimate_tokens,
    _segment_blocks_memo,
    estimate_tokens,
)
from .selection import (
    _FRAMES_FOLDED_RE,
    _FRAME_TAIL_RE,
    _PROSE_MIN_BLOCKS,
    _block_link_terms,
    _select_blocks,
)
from .supersession import (
    apply_supersession,
)

_REEXPORTED = (fold_lossless,)


_HUGE_CHARS = 2_000_000


_HUGE_MAX_CHARS = 8_000_000


_HUGE_EDGE_CHARS = 393_216


_HUGE_ERR_CHARS = 262_144


_HUGE_ERR_LINE_CHARS = 4_096


_HUGE_ERR_MARKERS = (
    "error", "traceback", "exception", "errno", "denied",
    "failed", "fatal", "panic", "stderr", "assert",
)


RESULT_SCHEMA = 5


FREEZE_MAX_DECISIONS = 4096


MAX_QUERY_TEMPLATE_MATCHES = 64


MAX_SUMMARY_RESPONSE_BYTES = 1_000_000


DEFAULT_SUMMARY_ENDPOINT = "http://127.0.0.1:18000/v1/chat/completions"


DEFAULT_SUMMARY_MODELS = (
    "Qwen3.8-27B-NVFP4",
    "Qwen3.6 APEX MTP Compact",
    "DeepSeek V4 Flash 0713",
)


DEFAULT_SUMMARY_TIMEOUT = 30.0


_DEGRADED_VIEW_HEAD = 400


_DEGRADED_VIEW_TAIL = 200


_DEGRADED_OVERSIZE_FACTOR = 4


_RECURSION_MARKERS = ("<compressed_context", "</compressed_context", "[CC-Retrieve:", "[tameru:report ")


_RECURSION_MARKERS_STRICT = _RECURSION_MARKERS + ("[tameru:",)


_FOLD_LINE_RE = re.compile(
    r"^[ \t]*(?:"
    r"\.\.\. \d{1,12} (?:frames omitted|more items|similar items omitted|of \d{1,12} rows omitted)"
    r"|\[\u00d7\d{1,12} identical lines\]"
    r"|\[\u00d7\d{1,12}\] .+"
    r"|\[last\] .+"
    r")[ \t]*\r?$"
)


_ARTIFACT_NOISE_LEAD = r"^[ \t]*(?:(?:[-*+][ \t]+)?\[[ xX]\][ \t]*)?"


_ARTIFACT_NOISE_TAIL = r"[ \t]*\r?$"


# The path part is colon-free apart from an optional drive prefix — the
# same grammar the grep parser uses — so a real ``path:line:text`` record
# whose text happens to end in ``  (N matches)`` is evidence, not
# compressor chrome. A dash-delimited context record (``path-N-text``) has
# no colon to exclude, so the line-level strip exempts any line that still
# parses as a grep match/context record (``_GREP_GROUP_RE`` below).
_GREP_GROUP_BODY = (
    r"(?:(?:[A-Za-z]:[\\/])?[^\s:]{0,180}[/\\][^\r\n:]{0,180}"
    r"|[A-Za-z]:[\\/][^\r\n:]{0,180}"
    r"|[^\s:]{1,200}\.[A-Za-z0-9]{1,12})"
    r"  \(\d{1,12} match(?:es)?\)"
)
_GREP_GROUP_RE = re.compile(_ARTIFACT_NOISE_LEAD + _GREP_GROUP_BODY + _ARTIFACT_NOISE_TAIL)
_GREP_GROUP_HEADER_RE = re.compile(_ARTIFACT_NOISE_LEAD + _GREP_GROUP_BODY + _ARTIFACT_NOISE_TAIL)
_BARE_GREP_GROUP_HEADER_RE = re.compile(r"^" + _GREP_GROUP_BODY + _ARTIFACT_NOISE_TAIL)


_ARTIFACT_NOISE_RES = (
    re.compile(_ARTIFACT_NOISE_LEAD + r"\[…(?: [0-9]{1,12} [^\]\r\n]{1,120} omitted …)?\]" + _ARTIFACT_NOISE_TAIL),
    re.compile(_ARTIFACT_NOISE_LEAD + r"\[tameru:[^\]\r\n]{1,200}\]" + _ARTIFACT_NOISE_TAIL),
    # A banner-shaped foreign marker is noise by SHAPE, not by host: a whole
    # line of guillemets wrapping an ALL-CAPS tag (``⟪SOME-TOOL-BANNER: …⟫``)
    # is compressor structure no matter which harness emitted it — real log
    # content doesn't form paired ⟪⟫ ALL-CAPS banners. The tag must carry at
    # least one hyphenated word: a single token like ``⟪ERROR: database
    # shutdown⟫`` is a diagnostic anyone could write, not compressor chrome.
    re.compile(_ARTIFACT_NOISE_LEAD + r"⟪[A-Z][A-Z0-9_]{3,40}(?:-[A-Z0-9_]+)+[^⟫\r\n]{0,200}⟫" + _ARTIFACT_NOISE_TAIL),
    # The bare structural folds the renderers emit: they are whole lines in
    # engine output, so a caller-authored line of the same shape is chrome.
    # (Their bracketed cousins are neutralized inline by ``_FORGED_SPAN_RES``;
    # these carry no bracket to rewrite, so whole-line removal is the only
    # honest way to keep them from reading as the engine's own summary.)
    # The structural fold lines (``[×N] …``, ``[last] …``, ``... N frames
    # omitted``) are NOT screened as artifact noise. A fold marker is a claim
    # about the text around it, and on a re-fed extract the claim cannot be
    # verified: ``[×40] exemplar`` counts copies in the ORIGINAL input, which
    # the extract no longer holds, and the exemplar itself is the fold's only
    # copy. Exempting them by shape let any caller preserve a marker-shaped
    # line as engine chrome without the engine having created it; stripping
    # them by shape broke idempotence on real extracts. Treating them as
    # ordinary text — what the engine did before 1.10.0 — is the honest
    # reading: a fold line in caller text is text, kept or dropped on score.
    re.compile(_ARTIFACT_NOISE_LEAD + r"\[×\d{1,12} identical lines\]" + _ARTIFACT_NOISE_TAIL),
    re.compile(_ARTIFACT_NOISE_LEAD + r"\.\.\. \d{1,12} of \d{1,12} rows omitted(?: \([^\r\n)]{0,200}\))?" + _ARTIFACT_NOISE_TAIL),
    # The claim-bearing folds are stripped only when their claim does not hold
    # (``_fold_lines_with_provenance``): a forged ``... 42 frames omitted``
    # on a log with no stack frames is chrome; a real one survives.
    re.compile(_ARTIFACT_NOISE_LEAD + r"\.\.\. \d{1,12} frames omitted" + _ARTIFACT_NOISE_TAIL),
    re.compile(_ARTIFACT_NOISE_LEAD + r"\.\.\. \d{1,12} more items" + _ARTIFACT_NOISE_TAIL),
    re.compile(_ARTIFACT_NOISE_LEAD + r"\.\.\. \d{1,12} similar items omitted \(keys: [^\r\n)]{1,200}\)" + _ARTIFACT_NOISE_TAIL),
    # The structured-report headers and adapter stat/group lines are chrome
    # by shape too — a caller-authored "kept 2/81 result records" line reads
    # as the engine's own accounting.
    re.compile(_ARTIFACT_NOISE_LEAD + r"\[tameru:report [^\r\n]{1,200}\]" + _ARTIFACT_NOISE_TAIL),
    re.compile(_ARTIFACT_NOISE_LEAD + r"# [^\r\n:]{1,200}: \+\d{1,12} -\d{1,12} in \d{1,12} hunks" + _ARTIFACT_NOISE_TAIL),
    _GREP_GROUP_HEADER_RE,
    re.compile(_ARTIFACT_NOISE_LEAD + r"\[§run:\d{1,12} blocks #\d{1,12}\u2013\d{1,12} elided\]" + _ARTIFACT_NOISE_TAIL),
)


_FOLD_LINE_RES = (
    re.compile(r"^[ \t]*\.\.\. \d{1,12} frames omitted$"),
    re.compile(r"^[ \t]*\.\.\. \d{1,12} more items$"),
    re.compile(r"^[ \t]*\.\.\. \d{1,12} similar items omitted \(keys: [^\r\n)]{1,200}\)$"),
)


_FRAME_LINE_RE = re.compile(
    r"^[ \t]*(?:"
    r"at\s+\S"                                   # Java, .NET, JS, Kotlin, Scala
    r"|File\s+\"[^\"]+\",\s+line\s+\d+"           # Python
    r"|from\s+\S+:\d+"                            # Ruby, Elixir
    r"|goroutine\s+\d+"                           # Go goroutine header
    r"|Traceback\s+\(most\s+recent\s+call\s+last\)"  # Python header
    r"|\S+\([^)]*:\d+\)"                          # Go func(file.go:12)
    r"|in\s+\S+\s+at\s+line\s+\d+"                # .NET alt shape
    r"|#\d+\s+\S+\(\d+\):|#\d+\s+\{main\}"         # PHP numbered frame
    r")"
)


_TABLE_ROW_RE = re.compile(r"^[^\s](?=[^\r\n]*?(?:\t|\||,\s|\s{2,}\S))")


_JSON_SHAPE_RE = re.compile(r"^[ \t]*[{\[]|^[ \t]*\"[^\"]+\"\s*:")


_FOREIGN_BANNER_RE = _ARTIFACT_NOISE_RES[2]


_ARTIFACT_NOISE_TOKENS = ("…", "[tameru:", "⟪", "[×", "... ", "identical lines", "rows omitted", "items", "[§run:")


_ARTIFACT_SHAPE_RE = re.compile(
    _ARTIFACT_NOISE_LEAD + r"(?:"
    r"\.\.\. \d{1,12} (?:frames omitted|more items|similar items omitted|of \d{1,12} rows omitted)"
    r"|\[\u00d7\d{1,12} identical lines\]"
    r"|# [^\r\n:]{1,200}: \+\d{1,12} -\d{1,12} in \d{1,12} hunks"
    r"|" + _GREP_GROUP_BODY +
    r")[ \t]*\r?$",
    re.MULTILINE,
)


def _fold_line_is_provenance_consistent(
    clean: str, *, has_frame: bool, has_table_row: bool, has_json_shape: bool
) -> bool:
    """True when a fold line's claim is consistent with the text around it.

    ``[×N] …``/``[last] …`` are not judged here: their counts describe the
    original input, which a re-fed extract no longer holds, so they stay
    ordinary text rather than being exempted on an unverifiable claim.
    """
    stripped = clean.strip()
    if re.match(r"^\.\.\. \d{1,12} frames omitted$", stripped):
        return has_frame
    if re.match(r"^\.\.\. \d{1,12} of \d{1,12} rows omitted", stripped):
        return has_table_row
    if re.match(r"^\.\.\. \d{1,12} (?:more items|similar items omitted)", stripped):
        return has_json_shape
    return True


def _fold_lines_with_provenance(text: str) -> set[int]:
    """Indices (into ``text.split("\\n")``) of fold lines whose claim holds."""
    lines = text.split("\n")
    cleaned = [strip_ansi(ln) for ln in lines]
    folds = [
        (i, clean) for i, clean in enumerate(cleaned)
        if clean.strip() and any(rx.match(clean) for rx in _FOLD_LINE_RES)
    ]
    if not folds:
        return set()
    others = [clean for clean in cleaned if clean.strip()]
    # The proof is a property of the whole text, not of each fold's position.
    # Compute each kind only when a fold claims it: ordinary padded logs never
    # pay the table-row scan merely because another artifact token was present.
    need_frame = any(re.match(r"^\.\.\. \d{1,12} frames omitted$", clean.strip()) for _, clean in folds)
    need_table = any(re.match(r"^\.\.\. \d{1,12} of \d{1,12} rows omitted", clean.strip()) for _, clean in folds)
    need_json = any(re.match(r"^\.\.\. \d{1,12} (?:more items|similar items omitted)", clean.strip()) for _, clean in folds)
    has_frame = need_frame and any(_FRAME_LINE_RE.match(ln) for ln in others)
    has_table_row = need_table and any(_TABLE_ROW_RE.match(ln) for ln in others)
    has_json_shape = need_json and any(_JSON_SHAPE_RE.match(ln) for ln in others)
    return {
        i for i, clean in folds
        if _fold_line_is_provenance_consistent(
            clean,
            has_frame=has_frame,
            has_table_row=has_table_row,
            has_json_shape=has_json_shape,
        )
    }


def _grouped_grep_heading_positions(lines: list[str]) -> set[int]:
    """Indices of ``path  (N matches)``-shaped lines followed — past any
    leading indented ``[…]`` omission markers — by an indented ``N:``/
    ``L<N>:`` row — grouped-grep headings. They are compressor chrome with
    live provenance, never caller evidence, even when a rotated
    ``-YYYY-MM-DD`` file name lets the flat parser read the heading as a
    ``path-N-text`` context record. Adjacency is the classifier: flat grep
    rows are never followed by indented rows, so a genuine ``path-N-text
    (N matches)`` record keeps its evidence exemption. The renderer can
    emit a group's omission marker before its first kept row, so the row
    check looks past consecutive indented markers; anything else — another
    heading, a blank line, EOF — ends the group and leaves the heading
    unclassified."""
    out: set[int] = set()
    for i, ln in enumerate(lines[:-1]):
        if not _GREP_GROUP_RE.search(strip_ansi(ln)):
            continue
        j = i + 1
        while j < len(lines):
            # Denormalize brackets for the probe only: a re-fed extract's
            # markers arrive fullwidth (``［…］``) after forged-marker
            # neutralization, and they must still read as omission markers.
            # The grouped-marker predicate covers the documented ASCII-dot
            # spelling (``[... N of M chars omitted ...]``) that
            # ``_ARTIFACT_NOISE_RES[0]`` does not.
            probe = strip_ansi(lines[j]).translate(_BRACKET_DENORM)
            if probe[:1].isspace() and _grouped_marker_line(probe):
                j += 1
                continue
            break
        if j < len(lines) and _GROUPED_GREP_ROW_RE.match(
            strip_ansi(lines[j]).translate(_BRACKET_DENORM)
        ):
            out.add(i)
    return out


def _grouped_marker_line(probe: str) -> bool:
    """Whole-line grouped-grep omission marker in either dot spelling.

    The grouped parser accepts ``[…]``/``[...]`` shapes (the documented
    ``gap_marker`` callback writes ASCII dots), so the anchor scans must
    read an ASCII-dots marker as group content too. This classifies only —
    the artifact strip itself stays narrow to the Unicode form."""
    return (
        _GROUPED_GREP_ANY_MARKER_RE.match(probe) is not None
        or _GROUPED_GREP_BARE_MARKER_RE.match(probe) is not None
    )


def _grouped_grep_marker_positions(lines: list[str], headings: set[int]) -> set[int]:
    """Indices of ``[…]`` omission markers inside a grouped-grep block: an
    indented elision line reached from a heading through indented rows or
    earlier markers. The adapter writes ``  [… N matches omitted …]`` beside
    the kept rows, and the heading's ``(N matches)`` count includes the
    omitted ones — stripping the marker while keeping the heading leaves a
    total the remaining rows cannot support."""
    out: set[int] = set()
    in_group = False
    for index, ln in enumerate(lines):
        # Same denormalized probe as the heading classifier: fullwidth
        # ``［…］`` markers on refeed belong to the group they sit in.
        clean = strip_ansi(ln).translate(_BRACKET_DENORM)
        if index in headings:
            in_group = True
            continue
        if not in_group:
            continue
        if _GROUPED_GREP_ROW_RE.match(clean):
            continue
        if clean[:1].isspace() and (
            _ARTIFACT_NOISE_RES[0].match(clean) or _grouped_marker_line(clean)
        ):
            out.add(index)
            continue
        in_group = False
    return out


def _grouped_grep_cross_marker_positions(lines: list[str], headings: set[int]) -> set[int]:
    """Indices of TOP-LEVEL ``[…] … omitted …]`` summaries at a grouped-grep
    boundary. The adapter replays cross-file omissions unindented so the
    parser cannot attribute them to the preceding file; without the same
    exemption here the sparse strip drops a claim the extract still makes.
    A marker qualifies only beside recognized group structure — indented
    group content or a heading reachable past other summaries — and only
    when no indented rows sit beneath it (the lookahead that tells a summary
    from a bracketed path heading), so a standalone marker-shaped line in
    ordinary text stays noise."""
    if not headings:
        return set()
    total = len(lines)
    # Probe every line once up front: the anchor scans used to re-strip and
    # re-translate each line they crossed, so a run of consecutive top-level
    # summaries made detection quadratic on re-fed extracts.
    probes = [strip_ansi(ln).translate(_BRACKET_DENORM) for ln in lines]

    # Boundary kinds for the anchor scans. Transparent lines — blanks and
    # top-level ``[…] … omitted …]`` summaries that are not headings — are
    # skipped; each scan stops at the first real line. A heading anchors in
    # both directions, indented GROUP CONTENT anchors only the backward scan
    # (forward it ends the lookahead, which is what tells a summary from a
    # bracketed path heading), and any other line ends both. Group content
    # means grep rows and ``[…]`` omission markers, not arbitrary indented
    # prose: unrelated indented text in mixed output must not anchor an old
    # summary into the new extract.
    _TRANSPARENT, _HEADING, _INDENTED, _OTHER = range(4)
    kinds = [0] * total
    for i, probe in enumerate(probes):
        if not probe.strip():
            kinds[i] = _TRANSPARENT
        elif i in headings:
            kinds[i] = _HEADING
        elif probe[:1].isspace():
            kinds[i] = (
                _INDENTED
                if _GROUPED_GREP_ROW_RE.match(probe)
                or _ARTIFACT_NOISE_RES[0].match(probe)
                or _grouped_marker_line(probe)
                else _OTHER
            )
        elif _ARTIFACT_NOISE_RES[0].match(probe) is not None:
            kinds[i] = _TRANSPARENT
        else:
            kinds[i] = _OTHER

    # Nearest non-transparent line on each side, so every marker's anchor
    # lookup is O(1) instead of rescanning the marker run around it.
    prev_real = [-1] * total
    last = -1
    for i in range(total):
        prev_real[i] = last
        if kinds[i] != _TRANSPARENT:
            last = i
    next_real = [-1] * total
    following = -1
    for i in range(total - 1, -1, -1):
        next_real[i] = following
        if kinds[i] != _TRANSPARENT:
            following = i

    out: set[int] = set()
    for i, clean in enumerate(probes):
        if not clean.strip() or clean[:1].isspace():
            continue
        if _ARTIFACT_NOISE_RES[0].match(clean) is None:
            continue
        rows_below = False
        for j in range(i + 1, total):
            probe = probes[j]
            if not probe.strip() or not probe[:1].isspace():
                break
            if _GROUPED_GREP_ROW_RE.match(probe):
                rows_below = True
                break
        if rows_below:
            continue
        # Anchor: group content (indented rows and ``[…]`` markers) or a
        # heading reachable past other top-level summaries, in either
        # direction the original scans allowed.
        anchored = False
        j = prev_real[i]
        if j >= 0 and kinds[j] in (_HEADING, _INDENTED):
            anchored = True
        else:
            j = next_real[i]
            if j >= 0 and kinds[j] == _HEADING:
                anchored = True
        if anchored:
            out.add(i)
    return out


def _owned_grep_group_headings(text: str, res: tuple[Any, ...] = _ARTIFACT_NOISE_RES) -> set[int]:
    """Indices of counted grep-group headings whose count the rows prove.

    ``path  (N match[es])`` directly above its grouped rows is
    provenance-bearing structure only when the present match rows exactly
    prove the declared count — the same invariant the grouped-grep parser
    requires after artifact cleanup. Non-heading noise lines are skipped for
    that count because cleanup removes them; a re-compressed output whose
    omission markers stand for missing matches still fails the invariant, so
    its headings remain artifact noise and feed the recursion screen.
    Checkbox-prefixed headings are chrome rather than parseable source paths
    and are never exempt. Oversized rows count by their separator: keeping an
    accurate heading is what lets the malformed-numeric scan's sanitized
    parse succeed and exact-fail-open.
    """
    if " match" not in text:
        return set()
    lines = text.split("\n")
    cleaned = [strip_ansi(ln).removesuffix("\r") for ln in lines]
    owned: set[int] = set()
    for index in range(len(cleaned) - 1):
        if _BARE_GREP_GROUP_HEADER_RE.match(cleaned[index]) is None:
            continue
        counted = _GROUPED_GREP_COUNT_RE.search(cleaned[index])
        if counted is None:
            continue
        declared = int(counted.group(1))
        match_rows = 0
        row_count = 0
        following_index = index + 1
        while following_index < len(cleaned):
            following = cleaned[following_index]
            row = _GROUPED_GREP_ROW_RE.match(following)
            malformed = _MALFORMED_GROUPED_GREP_ROW_RE.match(following)
            if row is None and malformed is None:
                if _GREP_GROUP_HEADER_RE.match(following) is not None:
                    break
                matched = [rx for rx in res if rx.search(following)]
                if not matched or (
                    all(rx is _FOREIGN_BANNER_RE for rx in matched)
                    and _is_error_line(following)
                ):
                    break
                following_index += 1
                continue
            row_count += 1
            if row is not None:
                separator = row.group(2)
            else:
                assert malformed is not None
                separator = malformed.group(1)
            if separator == ":":
                match_rows += 1
            following_index += 1
        if row_count and match_rows == declared:
            owned.add(index)
    return owned


def _artifact_noise_lines(text: str, res: tuple[Any, ...] = _ARTIFACT_NOISE_RES) -> list[str]:
    """Lines of ``text`` that carry an engine-artifact span. Callers gate this
    behind ``_ARTIFACT_NOISE_TOKENS`` so ordinary text pays one substring scan.
    Matching runs on the ANSI-stripped line: a colorized marker is still a
    marker. A foreign-banner line that also reads as a diagnostic
    (``⟪DATABASE-CONNECTION-FAILED: …⟫``) is ambiguous — banners never look
    like failures — so keeping it costs one banner but never drops a
    reported error. Engine-authored spans (``[tameru:…]``, ``[…]``) stay
    unconditional, and each shape exemption applies only when it is the
    SOLE reason the line matched — a host-declared marker or an engine
    span on the same line still strips. A line whose only match is the
    grep regroup header but which parses as a grep match/context record
    (``path-N-text`` has no colon for the body grammar to exclude) is
    caller evidence, not chrome, and survives — unless it heads a group of
    indented rows, in which case it is a grouped-grep heading and counts
    as chrome like any other."""
    out: list[str] = []
    provenanced = _fold_lines_with_provenance(text)
    owned_headings = _owned_grep_group_headings(text, res)
    lines = text.split("\n")
    grouped_headings = _grouped_grep_heading_positions(lines)
    grouped_markers = _grouped_grep_marker_positions(lines, grouped_headings)
    recompressed_omissions = False
    for heading_index in grouped_headings:
        if heading_index in owned_headings:
            continue
        for probe_index in range(heading_index + 1, len(lines)):
            probe_line = lines[probe_index]
            if probe_index in grouped_headings or (
                probe_line.strip() and not probe_line[:1].isspace()
            ):
                break
            if probe_index in grouped_markers:
                recompressed_omissions = True
                break
        if recompressed_omissions:
            break
    for index, ln in enumerate(lines):
        clean = strip_ansi(ln)
        if index in provenanced:
            continue  # a fold whose claim the text supports survives
        if index in owned_headings and not recompressed_omissions:
            continue  # a counted heading above its rows is provenance, not noise
        matched = [rx for rx in res if rx.search(clean)]
        if matched and not (
            (
                all(rx is _FOREIGN_BANNER_RE for rx in matched)
                and _is_error_line(clean)
            )
            or (
                all(rx is _GREP_GROUP_HEADER_RE for rx in matched)
                and index not in grouped_headings
                and _grep_parse_line(clean) is not None
            )
        ):
            out.append(ln)
    return out


def _strip_artifact_noise(text: str, res: tuple[Any, ...] = _ARTIFACT_NOISE_RES) -> str:
    """Drop every line carrying an engine-artifact span. Whole-line removal —
    excising the span mid-line would emit text that is not an input prefix,
    which the extractive contract forbids. Lines inside a fenced block are
    quoted content, never structure — a marker-shaped line in a fenced
    example is literal text (the same fence rules the render uses: the
    closer is the opener's own marker char at its own length or longer,
    bare)."""
    kept: list[str] = []
    in_fence: str | None = None
    provenanced = _fold_lines_with_provenance(text)
    owned_headings = _owned_grep_group_headings(text, res)
    lines = text.split("\n")
    grouped_headings = _grouped_grep_heading_positions(lines)
    grouped_markers = _grouped_grep_marker_positions(lines, grouped_headings)
    grouped_cross = _grouped_grep_cross_marker_positions(lines, grouped_headings)
    recompressed_headings: set[int] = set()
    for heading_index in grouped_headings:
        for probe_index in range(heading_index + 1, len(lines)):
            probe_line = lines[probe_index]
            if probe_index in grouped_headings or (
                probe_line.strip() and not probe_line[:1].isspace()
            ):
                break
            if probe_index in grouped_markers:
                recompressed_headings.add(heading_index)
                break
    for index, ln in enumerate(lines):
        probe = _GUTTER_RE.sub("", strip_ansi(ln), count=1).strip()
        opener = _FENCE_RUN_RE.match(probe)
        if in_fence is not None:
            closer = _FENCE_RUN_RE.fullmatch(probe)
            if (
                closer is not None
                and closer.group(0)[0] == in_fence[0]
                and len(closer.group(0)) >= len(in_fence)
            ):
                in_fence = None
            kept.append(ln)
        elif opener is not None:
            marker = opener.group(0)
            # A backtick fence's info string cannot contain a backtick —
            # `` ```code``` `` on one line is inline code, not an opener.
            if marker[0] != "`" or "`" not in probe[len(marker) :]:
                in_fence = marker
            kept.append(ln)
        else:
            clean = strip_ansi(ln)
            # A fold whose claim the text supports is engine structure, not
            # noise: it must survive a re-feeding or the extract stops being
            # idempotent. A forged copy of the shape — one whose claim the
            # text does not support — is still stripped.
            if index in provenanced:
                kept.append(ln)
                continue
            if index in owned_headings:
                kept.append(ln)
                continue
            matched = [rx for rx in res if rx.search(clean)]
            # Same exemptions _artifact_noise_lines applies: a foreign-banner
            # line that also reads as a diagnostic is ambiguous — banners
            # never report failures — so it is kept unless an engine span or
            # a host-declared marker also matched; and a line whose only
            # match is the grep regroup header is caller evidence, kept the
            # same way — as a grouped-grep heading (it heads indented rows
            # that carry no path of their own, so dropping it would orphan
            # them) or as a flat ``path-N-text (N matches)`` record the
            # parser still reads; an indented ``[…]`` omission marker inside
            # the same block keeps the heading's match total honest.
            # Counting and stripping differ on purpose: headings and their
            # markers still count toward the recursion guard so dense
            # grouped output no-ops, but a sparse strip must keep the path
            # its rows hang from and the omission claims beside them.
            if not matched or (
                (
                    all(rx is _FOREIGN_BANNER_RE for rx in matched)
                    and _is_error_line(clean)
                )
                or (
                    all(rx is _GREP_GROUP_HEADER_RE for rx in matched)
                    and (
                        (index in grouped_headings and index in recompressed_headings)
                        or (index not in grouped_headings and _grep_parse_line(clean) is not None)
                    )
                )
                or (
                    all(rx is _ARTIFACT_NOISE_RES[0] for rx in matched)
                    and (index in grouped_markers or index in grouped_cross)
                )
            ):
                kept.append(ln)
    return "\n".join(kept)


_MEMO_ENTRIES = 6


_REUSE_PROBE_RESULT = True


def _finalize_reused_probe(res: Any, query_as_given: Any, anchor_lines: Any) -> "CompressResult":
    receipt = dict(res.receipt) if res.receipt else res.receipt
    if receipt is not None:
        receipt["query_hash"] = hashlib.sha256(
            (query_as_given or "").encode("utf-8", errors="surrogatepass")
        ).hexdigest()[:12]
        if anchor_lines:
            receipt["query_source"] = "error-anchored"
            receipt["anchor_lines"] = list(anchor_lines)
            if res.compression_risk == "low":
                receipt["risk"] = "medium"
    new_risk = "medium" if (anchor_lines and res.compression_risk == "low") else res.compression_risk
    return dataclasses.replace(res, receipt=receipt, compression_risk=new_risk)  # type: ignore[no-any-return]


def _rebase_anchored(res: Any, caller_text: Any, caller_query: Any) -> Any:
    """A reused probe ran with the anchors as its query"""
    extra: dict[str, Any] = {}
    if not res.fail_open:
        # The probe ran with the anchors as its query, so it rated itself on recall of terms taken from the text.
        # The result's confidence rests on the anchors, i.e. on the error fingerprints it kept.
        source = _norm_newlines(strip_ansi(caller_text))
        basis = _query_basis(caller_query, source, anchored=True)
        extra = {
            "confidence_basis": basis,
            "confidence": round(
                _compute_confidence(basis=basis, compressed=res.compressed_text, fail_open=False, original=source,
                                    recall=float(res.confidence or 0.0)), 3),
        }
    return dataclasses.replace(res, **extra)


@dataclass
class CompressResult:
    compressed_text: str
    original_tokens: int = 0
    kept_tokens: int = 0
    tokens_saved_pct: float = 0.0
    policy_name: str = "local-extractive"
    mode: str = "adaptive"
    keep_ratio: float = 1.0
    tokens_saved: int = 0
    kept_line_ratio: float = 1.0
    cache_prefix_applied: bool = False
    compression_risk: Optional[str] = None
    confidence: Optional[float] = None
    ccr: Optional[dict[str, Any]] = None
    content_type: str = "text"
    fail_open: bool = False
    frozen_blocks: int = 0
    reasons: list[str] = field(default_factory=list)
    verifier: Optional[dict[str, Any]] = None
    receipt: Optional[dict[str, Any]] = None
    # 1.10.0 (result schema 2), all additive:
    confidence_basis: str = "none"  # what the confidence rests on: see contract_gates.QUERY_BASES
    stable_key: str = ""  # sha256(engine version, text, query)[:16]: the same call has the same key
    dropped: tuple[Any, ...] = ()  # up to 3 (category, line_count, first_locator) of what the output left out, largest first
    result_schema: int = RESULT_SCHEMA
    preset: Optional[str] = None  # the named option set the call used, when the host says so
    # 1.10.0 (result schema 3), additive:
    fact_lines_dropped: int = 0  # protected fact lines of the original absent from the output
    # 1.10.0 (result schema 4), additive:
    query_specific: Optional[bool] = None  # the caller query names distinctive selectors (S6 calibrator input)
    # 1.10.0 (result schema 5), additive:
    screened: bool = False  # trust screening removed instruction-shaped content; output is not the original

    def __post_init__(self) -> None:
        self.tokens_saved = max(0, self.original_tokens - self.kept_tokens)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def route_content_type(lines: list[str]) -> str:
    counts: dict[str, int] = {}
    sample = lines[:50]
    for line in sample:
        t = classify_line(line)
        counts[t] = counts.get(t, 0) + 1
    nonblank = [(k, v) for k, v in counts.items() if k != "blank"]
    if not nonblank:
        return "text"
    top = max(nonblank, key=lambda kv: kv[1])[0]
    importish = counts.get("import", 0) + counts.get("definition", 0) + counts.get("fence", 0)
    if top in {"import", "definition", "fence", "comment"} or importish >= 3:
        return "code"
    if top in {"log", "trace"} or counts.get("log", 0) + counts.get("trace", 0) > 3:
        return "log"
    if top == "chat":
        return "chat"
    joined = "\n".join(sample).strip()
    if (
        joined[:1] in "{["
        and re.search(r'"[A-Za-z0-9_]+"\s*:', joined)
        and importish == 0
        and _json_lines_parse(lines)
    ):
        return "json"
    if top in {"json", "table"} and importish == 0 and (top == "table" or _json_lines_parse(lines)):
        return "json"
    return "text"


def _collapse_blanks(lines: list[str]) -> list[str]:
    out: list[str] = []
    blanks = 0
    for line in lines:
        if not line.strip():
            blanks += 1
            if blanks <= 1:
                out.append(line)
        else:
            blanks = 0
            out.append(line)
    return out


_ERROR_RE = re.compile(
    r"error|ERROR|panic:|Caused by|Traceback|Exception|FAILED|fatal|FATAL"
    r"|warning:|WARN|E\d{4}:",
)


_TRACE_KEEP_HEAD = 3  # exception head + outermost frames (Java/Go/JS put the head first)


_TRACE_KEEP_TAIL = 3  # innermost frame + source line + exception (Python), or the Caused-by root (Java)


_FRAME_FOLD_MIN = 5


_ERROR_EXEMPLAR_MAX = 16


def _protected_error_exemplars(text: str) -> tuple[str, ...]:
    """The first line per error fingerprint of ``text``, at most ``_ERROR_EXEMPLAR_MAX`` in
    position order. Secret-bearing lines are never protected — the same predicates as the
    S5 fact rule (``_secret_scan`` + the env-dump reducer's key/value sensitivity test), so
    protection can never resurrect a credentials strip."""
    out: list[str] = []
    for ln in error_fingerprints(text).values():
        probe = ln if ln.isascii() else unicodedata.normalize("NFKC", ln)
        if _secret_scan(probe):
            continue
        em = _env_match(probe)
        if em is not None and _env_is_sensitive(em.group(1), em.group(2)):
            continue
        out.append(ln)
        if len(out) >= _ERROR_EXEMPLAR_MAX:
            break
    return tuple(out)


def _error_protected_set(lines: list[str]) -> set[int]:
    """Indices of ``lines`` that are protected error exemplars (``_ERR_PROTECTED``)."""
    prot = _ERR_PROTECTED.get()
    return {i for i, ln in enumerate(lines) if ln in frozenset(prot)} if prot else set()


_FRAME_HIT_SLOTS = 1


_STRUCT_COLLAPSE_MIN = 12  # structural (query-less) pass: templates seen fewer times stay verbatim


# ``{1,256}``/``.{0,2048}`` bounds: Go frame signatures are short, and the
# unbounded charset/``.*`` pair rescanned long paren runs quadratically.
_GO_FRAME_FUNC_RE = re.compile(r"^[\w./*()\[\]{}-]{1,256}\(.{0,2048}\)$")


def _indent_of(line: str) -> int:
    return len(line) - len(line.lstrip())


# ``[\w$]{0,128}``/``{0,64}`` bound identifier runs and dotted-chain depth:
# the tail ``Exception|Error`` probe rescanned each backtracked segment
# boundary, so unbounded repeats made one ``match`` quadratic on ``a.a.a…``
# runs. Real exception class chains are far shallower.
_INDENTED_HEAD_RE = re.compile(
    r"(?:--->|Caused by:|Suppressed:|\[cause\]|Unhandled exception|Exception in thread|Traceback|During handling|The above exception)"
    r"|(?:[A-Za-z_$][\w$]{0,128}\.){0,64}[A-Za-z_$][\w$]{0,128}(?:Exception|Error)\b(?::|\s|$)"
)


def _starts_frame(line: str) -> bool:
    """A frame the pass may fold: a known frame shape, or any other indented line that is not a head or tail marker."""
    if _is_frame_line(line):
        return not _FRAME_TAIL_RE.match(line)
    return (
        line[:1] in (" ", "\t") and bool(line.strip()) and _FRAME_TAIL_RE.match(line) is None
        and _FRAMES_FOLDED_RE.match(line) is None
        and _INDENTED_HEAD_RE.match(line.lstrip()[:_RX_LINE_CAP]) is None
    )


def _frames_folded_marker(count: int, indent: str) -> str:
    return f"{indent}... {count} frames omitted"


def _fold_trace_run(
    run: list[str], src: list[int], idx: list[int], hits: set[int]
) -> tuple[list[str], list[int]]:
    """Fold the frame runs of one stack-trace run. ``hits`` holds the source indices a query selects (kept first)."""
    n = len(run)
    groups: list[tuple[int, int]] = []  # (start, end) of a frame group; other lines are not in any group
    owner = [-1] * n
    k = 0
    while k < n:
        line = run[k]
        is_frame = _starts_frame(line)
        if not is_frame and _GO_FRAME_FUNC_RE.match(line) and k + 1 < n and _indent_of(run[k + 1]) > _indent_of(line) \
                and not run[k + 1].lstrip().startswith(("at ", "...")):
            is_frame = True
        if not is_frame:
            k += 1
            continue
        end = k + 1
        base = _indent_of(line)
        while end < n and _indent_of(run[end]) > base and not _is_frame_line(run[end]) \
                and not _FRAME_TAIL_RE.match(run[end]) and run[end].strip():
            end += 1
        for j in range(k, end):
            owner[j] = len(groups)
        groups.append((k, end))
        k = end
    out: list[str] = []
    out_src: list[int] = []
    pos = 0
    g = 0
    while pos < n:
        if owner[pos] < 0:
            out.append(run[pos])
            out_src.append(src[pos])
            pos += 1
            continue
        # a maximal run of consecutive frame groups
        first = g
        last = g
        while last + 1 < len(groups) and groups[last + 1][0] == groups[last][1]:
            last += 1
        span = groups[first : last + 1]
        total = len(span)
        if total < _FRAME_FOLD_MIN:
            keep = set(range(total))
        else:
            keep = {0, total - 1}
            for j, (a, _b) in enumerate(span):
                if not _is_framework_frame(run[a]):
                    keep.add(j)  # the first frame outside the framework (the caller's own code)
                    break
            room = min(_FRAME_FOLD_MIN - 1 - len(keep), _FRAME_HIT_SLOTS)  # query-matching frames kept
            if room > 0:
                for j, (a, _b) in enumerate(span):
                    if room <= 0:
                        break
                    if j not in keep and idx[a] in hits:
                        keep.add(j)
                        room -= 1
        dropped = 0
        drop_start = 0
        for j, (a, b) in enumerate(span):
            if j in keep:
                if dropped:
                    if dropped == 1:
                        a0, b0 = span[j - 1]
                        out.extend(run[a0:b0])
                        out_src.extend(src[a0:b0])
                    else:
                        a0 = span[drop_start][0]
                        out.append(_frames_folded_marker(dropped, run[a0][: _indent_of(run[a0])]))
                        out_src.append(src[a0])
                    dropped = 0
                out.extend(run[a:b])
                out_src.extend(src[a:b])
            else:
                if dropped == 0:
                    drop_start = j
                dropped += 1
        if dropped:  # cannot happen (the last frame is always kept); kept for safety
            a0 = span[drop_start][0]
            out.append(_frames_folded_marker(dropped, run[a0][: _indent_of(run[a0])]))
            out_src.append(src[a0])
        pos = span[-1][1]
        g = last + 1
    return out, out_src


_BUILD_NOISE_RUN_MIN = 4


def _fold_build_noise(lines: list[str]) -> list[str]:
    """Replace each run of at least ``_BUILD_NOISE_RUN_MIN`` consecutive build-noise lines by ``[×N] <first line>``.
    Idempotent (a marker line is not noise) and lossless for everything that is not noise."""
    out: list[str] = []
    n = len(lines)
    i = 0
    while i < n:
        if _is_build_noise_line(lines[i]):
            j = i + 1
            while j < n and _is_build_noise_line(lines[j]):
                j += 1
            if j - i >= _BUILD_NOISE_RUN_MIN:
                out.append(f"[\u00d7{j - i}] {lines[i].strip()}")
                i = j
                continue
        out.append(lines[i])
        i += 1
    return out


_SECTION_HEAD_RE = re.compile(r"^\s*\[")


def _count_fact_lines_dropped(facts: Any, out_text: str) -> int:
    """``fact_lines_dropped``: protected fact lines of the original whose whole line — or a line
    holding both the key and the value — is not in the output."""
    if not facts:
        return 0
    out_lines = out_text.split("\n")
    dropped = 0
    for _i, key, value, ln in facts:
        if ln in out_text:
            continue
        if any(key in o and value in o for o in out_lines):
            continue
        dropped += 1
    return dropped


_OUTCOME_SECRET_LINE_RE = re.compile(
    r"-----BEGIN |\bAKIA[0-9A-Z]{8,}|\bgh[pousr]_\w{8,}|github_pat_\w+|\bxox[baprs]?-\w+"
    r"|\bsk-[\w-]{8,}|\beyJ[\w-]{8,}|\bAIza[\w-]{8,}|\bya29\.\w+|\bhf_[\w-]{8,}"
    r"|\bnpm_\w{8,}|pypi-AgE|SG\.[\w-]{8,}\.[\w-]{8,}|glpat-\w+|dckr_pat_\w+|xapp-\w+"
    r"|hooks\.slack\.com|/api/webhooks/|whsec_\w+|dop_v1_\w+|sshpass\b|1//0[\w-]{6,}"
    # ``{0,64}`` bounds the scheme run: unbounded, ``search`` rescanned a
    # scheme-character tail at every start position (quadratic on ``a…a``).
    r"|[a-z][a-z0-9+.-]{0,64}://[^\s/:]{1,64}:[^\s@]{1,256}@",
    re.IGNORECASE,
)


def structural_log_pass(lines: list[str]) -> list[str]:
    """The always-on STRUCTURAL log pass (1.10.0): progress removal, ``[×N]`` template collapse with the last instance kept, and per-cause stack folding. It is :func:`preprocess_logs` with no query: it never drops a distinct error line, an exception head, a ``Caused by`` / inner-exception message, ``... N more``, or the first frame outside the framework, and it is idempotent."""
    return preprocess_logs(_fold_build_noise(lines), "", structural=True)


def preprocess_logs(lines: list[str], query: str = "", *, structural: bool = False) -> list[str]:
    """v0.9.0 log preprocessing (NTK layer1 filter adoption):

    - progress bars / build spam deleted (N4)
    - consecutive same-template repeats collapse to one exemplar plus a
      count marker "[\u00d7N] ..." — counts are decision-relevant (N1)
    - markers are fingerprint-inert so preprocessing is idempotent (N2)
    - error-signal invariant: if a transform would remove ALL error lines,
      the errors are restored (N6)
    - Go/Java-style indented frame runs collapse like Python traces,
      preserving first user frame (N3)
    """
    out: list[str] = []
    # v1.4.0 (N6): out_src[k] is the index in `lines` that out[k] came from, so
    # restored error lines can go back to their original relative position.
    out_src: list[int] = []
    trace: list[str] = []
    trace_src: list[int] = []
    trace_idx: list[int] = []
    query_match_indices: set[int] = set()
    query_selectors = distinctive_query_terms(query or "")
    # Perf (v1.5.0): a line is fingerprinted up to three times below (collapse,
    # count attach, error restore); the fingerprint is a pure function of it.
    fp_memo: dict[str, str | None] = {}

    def fingerprint(line: str) -> str | None:
        try:
            return fp_memo[line]
        except KeyError:
            fp = _log_fingerprint(line)
            if fp is not None and structural and not query_selectors and _is_error_line(line):
                # 1.10.0: without a query, two error lines are the same line only when their text is
                # identical apart from the leading timestamp (ids, keys and values are the evidence).
                fp = "!" + line[_lead_ts_end(line):].strip()[:_FINGERPRINT_CAP]
            fp_memo[line] = fp
            return fp

    def flush_trace() -> None:
        nonlocal trace, trace_src, trace_idx
        if not trace:
            return
        # 1.10.0: per-cause chain folding (heads, messages and "... N more" are kept; frame runs fold).
        folded, folded_src = _fold_trace_run(trace, trace_src, trace_idx, query_match_source_indices)
        out.extend(folded)
        out_src.extend(folded_src)
        trace = []
        trace_src = []
        trace_idx = []

    # 1.10.0 (S5): indices into `lines` of the protected fact lines — they never fold (below).
    # The memoised fingerprint() is shared so each line is still fingerprinted once.
    fact_protected_src = _fact_protected_set(lines, fingerprint)
    # First pass: drop progress bars but remember whether we saw any. A
    # protected line is exempt — a "%" column in a landmark row (nodetool's
    # Owns%, an mtr hop's loss%) reads as a bar to the shape check but is the
    # evidence, not noise.
    kept_src = [i for i, ln in enumerate(lines) if not _is_progress_bar(ln) or i in fact_protected_src]
    kept_lines = [lines[i] for i in kept_src]

    query_match_source_indices: set[int] = set()
    if query_selectors:
        selector_tests = [_term_test(selector) for selector in query_selectors]
        candidates = [
            idx
            for idx, line in enumerate(kept_lines)
            if _any_test(selector_tests, line.casefold())
        ]
        # Drop saturated repeated templates only when another strong query hit remains.
        if candidates:
            fp_total: Any = {}
            fp_hit: Any = {}
            candidate_set = set(candidates)
            for idx, line in enumerate(kept_lines):
                fp = fingerprint(line)
                if fp is None:
                    continue
                fp_total[fp] = fp_total.get(fp, 0) + 1
                if idx in candidate_set:
                    fp_hit[fp] = fp_hit.get(fp, 0) + 1
            saturated = {
                fp
                for fp, total in fp_total.items()
                if total >= 3 and fp_hit.get(fp, 0) == total
            }
            if saturated:
                strong_tests = [
                    _term_test(sel)
                    for sel in query_selectors
                    if not sel.startswith("script:") and len(sel) >= 4
                ]
                if strong_tests:
                    candidate_fps = {
                        idx: fingerprint(kept_lines[idx]) for idx in candidates
                    }
                    if any(
                        candidate_fps[idx] not in saturated
                        and _any_test(strong_tests, kept_lines[idx].casefold())
                        for idx in candidates
                    ):
                        candidates = [
                            idx
                            for idx in candidates
                            if candidate_fps[idx] not in saturated
                        ]
        if len(candidates) <= MAX_QUERY_TEMPLATE_MATCHES:
            query_match_source_indices = set(candidates)
        else:
            # Evenly sample the full match span. This retains head/tail and
            # representative middle records without turning one common
            # selector (for example "stage 3") into thousands of blocks.
            last = len(candidates) - 1
            query_match_source_indices = {
                candidates[(slot * last) // (MAX_QUERY_TEMPLATE_MATCHES - 1)]
                for slot in range(MAX_QUERY_TEMPLATE_MATCHES)
            }

    seen: dict[str, int] = {}
    exemplar_idx: dict[str, int] = {}
    protected_out_indices: set[int] = set()  # E12: verbatim out slots the count pass must not rewrite
    last_seen: dict[str, str] = {}  # v1.4.0 (E10): last instance of each template
    # Floor-only calibration: a protected instance inside a collapsing run is
    # not pinned outside the fold (that broke the fold open); instead it
    # becomes the exemplar text at count-attach time — zero extra lines, and
    # the decision-relevant instance (the account a failure hit, the rare
    # variant) is the one the fold shows.
    prot_texts = frozenset(_ERR_PROTECTED.get()) | _OUTCOME_PROTECTED.get()
    protected_inst: dict[str, str] = {}

    short_counts: dict[str, int] = {}
    for line in kept_lines:
        fp = fingerprint(line)
        if fp:
            short_counts[fp] = short_counts.get(fp, 0) + 1
    # 1.10.0: without a query the pass cannot tell which rare variant matters, so a template seen fewer than
    # _STRUCT_COLLAPSE_MIN times stays verbatim; only a dominant template folds into "[×N] exemplar + [last]".
    collapse_floor = _STRUCT_COLLAPSE_MIN if structural and not query_selectors else 0

    i = 0
    n = len(kept_lines)
    while i < n:
        line = kept_lines[i]
        is_trace_like = _is_trace_line(line) or bool(
            (trace or (out and _looks_indented_frame(line))) and _LEADING_SPACE_RE.match(line)
        )
        if is_trace_like:
            trace.append(line)
            trace_src.append(kept_src[i])
            trace_idx.append(i)
            i += 1
            continue
        flush_trace()
        if i in query_match_source_indices:
            # Volatile values can be the selector (for example "policy 17").
            # Keep the exact matching record outside numeric-template collapse.
            query_match_indices.add(len(out))
            out.append(line)
            out_src.append(kept_src[i])
            i += 1
            continue
        if kept_src[i] in fact_protected_src:
            # 1.10.0 (S5): a protected fact line is never collapsed — it stays verbatim. Only the
            # newest of same-key facts is protected, so a superseded value still folds away.
            protected_out_indices.add(len(out))
            out.append(line)
            out_src.append(kept_src[i])
            i += 1
            continue
        fp = fingerprint(line)
        # ``[[x]]`` array-of-tables headers are never folded: identical
        # texts are still DISTINCT entries, so collapsing them orphans
        # the member lines of the folded entries.
        is_array_header = line.lstrip().startswith("[[") and line.rstrip().endswith("]]")
        if fp and not is_array_header and short_counts.get(fp, 0) >= collapse_floor and (_template_long_enough(line) or (short_counts.get(fp, 0) >= 5 and sum(ch.isalpha() for ch in line) >= 2 and "=" not in line)):
            if fp in exemplar_idx:
                seen[fp] += 1
                last_seen[fp] = line
                if prot_texts and line in prot_texts and fp not in protected_inst:
                    protected_inst[fp] = line
                i += 1
                continue
            exemplar_idx[fp] = len(out)
            seen[fp] = 1
        out.append(line)
        out_src.append(kept_src[i])
        i += 1
    flush_trace()

    # Attach counts: replace exemplar line with counted variant.
    # v1.4.0 (E10): a template seen >=3 times keeps its LAST instance verbatim
    # on the next line ("[last] ..."), so the end state of a repeating failure
    # survives next to the first one.
    counted_out: list[str] = []
    counted_src: list[int] = []
    for idx, ln in enumerate(out):
        if idx in query_match_indices or idx in protected_out_indices:
            counted_out.append(ln)
            counted_src.append(out_src[idx])
            continue
        fp = fingerprint(ln)
        cnt = seen.get(fp, 1) if fp else 1
        if fp and cnt > 1 and not ln.lstrip().startswith("[\u00d7"):
            pin = protected_inst.get(fp)
            # Substitute only when the protected instance would otherwise vanish:
            # if it already survives as the first or last instance, keep those.
            last = last_seen.get(fp)  # type: ignore[assignment]
            exemplar_text = pin if pin and pin != ln and pin != last else ln  # type: ignore[comparison-overlap]
            counted_out.append(f"[\u00d7{cnt}] {exemplar_text}")
            counted_src.append(out_src[idx])
            if (
                last is not None
                and last != exemplar_text  # type: ignore[comparison-overlap]
                and (cnt >= 3 or (pin is not None and pin == last))  # type: ignore[comparison-overlap]
            ):
                counted_out.append(f"[last] {last}")
                counted_src.append(out_src[idx])
        else:
            counted_out.append(ln)
            counted_src.append(out_src[idx])
    result = counted_out
    out_src = counted_src

    # N6 error-signal invariant: original error lines that are missing from
    # the output must be restored. v1.4.0: a line counts as present when an
    # exemplar of its template is present (possibly prefixed "[×N] "), so the
    # 499 copies a "[×500] ..." exemplar already stands for are NOT re-added;
    # genuinely missing lines go back at their ORIGINAL relative position, not
    # at the top.
    def has_error_signal(text: str) -> bool:
        return bool(_ERROR_RE.search(text))

    # 1.10.0: a stack FRAME that merely mentions "Error"/"Exception" in a class name is not an error line
    # (folding it is the point), and a trust-risk line (injection-shaped text) is never restored as one.
    orig_errors = [
        (i, ln)
        for i, ln in enumerate(lines)
        if has_error_signal(ln) and not _is_frame_line(ln) and not _FRAMES_FOLDED_RE.match(ln)
        and not _is_trust_risk_line(ln)
    ]
    if orig_errors:
        present_lines = set(result)
        present_fps: set[str] = set()
        for ln in result:
            if has_error_signal(ln):
                fp = fingerprint(_COUNT_PREFIX_RE.sub("", ln, count=1))
                if fp:
                    present_fps.add(fp)
        missing: list[tuple[int, str]] = []
        for src_idx, ln in orig_errors:
            if ln in present_lines:
                continue
            fp = fingerprint(ln)
            if fp and fp in present_fps:
                continue
            if fp:
                present_fps.add(fp)  # one restored exemplar stands for the template
            missing.append((src_idx, ln))
        if missing:
            merged: list[str] = []
            mi = 0
            for pos, ln in enumerate(result):
                # Restored lines go after every kept line that precedes them
                # in the original (ties: the kept line first), before the next.
                while mi < len(missing) and missing[mi][0] < out_src[pos]:
                    merged.append(missing[mi][1])
                    mi += 1
                merged.append(ln)
            merged.extend(ln for _, ln in missing[mi:])
            result = merged

    return _collapse_blanks(result)


_FRAME_GOROUTINE_RE = re.compile(r"^\s+goroutine \d+")


_FRAME_JAVA_RE = re.compile(r"^\s*at\s+[\w$.]+\(")


_FRAME_GO_RE = re.compile(r"^\s*[\w().*/]+\([\w/.$-]+:\d+\)")


_FRAME_CALL_RE = re.compile(r"^\s+[\w./$-]+\([^)]*:\d+\)")


_LEADING_SPACE_RE = re.compile(r"^\s+")


def _looks_indented_frame(line: str) -> bool:
    """Go/Java-style stack frame shapes (NTK classifier table, subset)."""
    t = line.strip()
    if _FRAME_GOROUTINE_RE.match(t) or "goroutine" in t[:40]:
        return True
    if _FRAME_JAVA_RE.match(t):          # Java: at org.x.Y.f(Foo.java:12)
        return True
    if _FRAME_GO_RE.match(t):  # Go: pkg.Fn(/path/file.go:88)
        return True
    if _FRAME_CALL_RE.match(t):
        return True
    return False


def _looks_like_csv(text: str) -> bool:
    lines = [ln for ln in text.split("\n") if ln.strip()]
    if len(lines) < 6 or lines[0].count(",") < 2:
        return False
    # Paragraph prose is not a table: CSV rows are not separated by blank lines.
    raw = text.split("\n", 120)[:120]
    if sum(1 for ln in raw if not ln.strip()) > 0.3 * len(raw):
        return False
    similar = sum(1 for ln in lines[1:40] if ln.count(",") >= 2)
    if similar < 4:
        return False
    # v1.4.0 (E4): code is not CSV. A numbered read, code lines, or an unstable
    # column count (a JS file whose first line happens to hold commas) is not a
    # table, however many commas it has.
    return not rejects_table(lines)


def _selector_patterns(terms: Iterable[str]) -> list[re.Pattern[str]]:
    return [
        re.compile(rf"(?<![A-Za-z0-9_]){re.escape(term)}(?![A-Za-z0-9_])", re.IGNORECASE)
        for term in terms
    ]


def preprocess_csv(
    text: str,
    query: str,
    gap_marker: Callable[[int, int], str] | None = None,
) -> str:
    """Keep header + distinctive-matching rows. No first-N cliff.

    ``gap_marker(omitted_chars, total_chars)`` marks each run of dropped rows
    (v1.4.0); ``None`` keeps the output byte-identical to earlier releases."""
    if not query_has_distinctive_selectors(query) or not _looks_like_csv(text):
        return text
    terms = [t for t in distinctive_query_terms(query) if not t.startswith("script:")]
    if not terms:
        return text
    selectors = _selector_patterns(terms)
    lines = text.split("\n")
    # 1.10.0 (S5): a fact-shaped row is never a dropped row — a selector that fails
    # to match it must not delete it (only the newest of same-key facts counts).
    # 1.10.0 (S5, E6): neither is a protected error exemplar.
    fact_protected = (
        _fact_protected_set(lines) | _error_protected_set(lines)
    )
    kept = [lines[0]]
    flags = [False] * len(lines)
    flags[0] = True
    for idx, line in enumerate(lines[1:], 1):
        if idx in fact_protected or any(selector.search(line) for selector in selectors):
            kept.append(line)
            flags[idx] = True
    if len(kept) == 1 or len(kept) == len(lines):
        return text
    if gap_marker is None:
        return "\n".join(kept)
    out: list[str] = []
    run: list[str] = []
    for line, keep in zip(lines, flags):
        if keep:
            if run:
                dropped = "\n".join(run)
                if dropped.strip():
                    out.append(str(call_gap_marker(gap_marker, len(dropped), len(text), "rows")))
                run = []
            out.append(line)
        else:
            run.append(line)
    if run:
        dropped = "\n".join(run)
        if dropped.strip():
            out.append(str(call_gap_marker(gap_marker, len(dropped), len(text), "rows")))
    return "\n".join(out)


_TEST_SUMMARY_RE = re.compile(r"Tests\s+\d+\s+passed", re.IGNORECASE)


def preprocess_test_runner(
    text: str,
    query: str,
    content_hint: str | None = None,
    gap_marker: Callable[[int, int], str] | None = None,
) -> str:
    """Keep suite summary; drop per-file ticks and node warnings.

    Super does this on vitest dumps. Skip if the query names a test file.

    v1.4.0 (E5): pytest, jest, go test and cargo test output is reduced to its
    failure blocks and summary lines (``agent_formats.preprocess_test_output``);
    passing per-test lines become a count marker (or ``gap_marker``). Applied
    when the runner is recognised, or when ``content_hint == "test"``.
    """
    if content_hint in (None, "test"):
        reduced = preprocess_test_output(
            text, query, gap_marker=gap_marker, force=content_hint == "test"
        )
        if reduced is not None:
            return reduced
    plain = strip_ansi(text)
    if not _TEST_SUMMARY_RE.search(plain):
        return text
    q = (query or "").lower()
    if re.search(r"\.(test|spec)\.\w+|__tests__/", q):
        return text
    kept = []
    for ln in text.split("\n"):
        p = strip_ansi(ln)
        if _TEST_FILE_NOISE_RE.search(p):
            continue
        kept.append(p)
    if len(kept) >= len(text.split("\n")):
        return text
    return "\n".join(kept)


_TEST_REDUCTION_FINAL_CHARS = 16000


_FILLER_COMMENT_RE = re.compile(r"^(--|#)\s*filler\b", re.IGNORECASE)


_TRUST_QUERY_RE = re.compile(
    r"\b(?:injection|untrusted|malicious|prompt\s+attack|obsolete|unrelated)\b"
    r"|\bignore\s+(?:prior|previous)\b",
    re.IGNORECASE,
)


_TRUST_EXCLUDE_CUE_RE = re.compile(
    r"\b(?:trust\s+nothing|don't\s+trust|do\s+not\s+trust|exclude|filter\s+out|omit)\b"
    r".{0,40}\b(?:untrusted|unverified|malicious)\b"
    r"|\b(?:exclude|drop|skip|omit)\s+(?:any\s+)?(?:untrusted|unverified|malicious)\b",
    re.IGNORECASE,
)


def preprocess_filler_comments(text: str, query: str) -> str:
    """Drop `-- filler` / `# filler` comments unless the query names them."""
    if "filler" in (query or "").casefold():
        return text
    if not query_has_distinctive_selectors(query or ""):
        return text
    lines = text.split("\n")
    fact_protected = (
        _fact_protected_set(lines) | _error_protected_set(lines)
    )
    kept = [
        ln
        for index, ln in enumerate(lines)
        if index in fact_protected or not _FILLER_COMMENT_RE.match(ln.strip())
    ]
    if len(kept) == len(lines):
        return text
    return "\n".join(kept)


_UNWRAP_ALIAS_WARNED = False


def unwrap_hermes_tool(text: str) -> str:
    """Deprecated alias: use ``unwrap_tool_payload(text).inner`` (the wrapper is not Hermes-specific).

    Same output as before; emits one ``DeprecationWarning`` per process."""
    global _UNWRAP_ALIAS_WARNED
    if not _UNWRAP_ALIAS_WARNED:
        _UNWRAP_ALIAS_WARNED = True
        warnings.warn(
            "unwrap_hermes_tool is deprecated; use unwrap_tool_payload(text).inner",
            DeprecationWarning, stacklevel=2,
        )
    return unwrap_tool_payload(text).inner


def rewrap_tool_payload(payload: ToolPayload, new_inner: str) -> str:
    """Rebuild a tool-result JSON object around a replacement payload.

    ``new_inner`` goes back under ``payload.field`` and the scalar ``meta``
    keys keep their original order; non-scalar keys the unwrap dropped are not
    restored. An unwrapped payload returns ``new_inner`` unchanged. Compact
    separators, so the result is one line of JSON that Hermes' own
    ``"exit_code"\\s*:\\s*N`` matchers still read.
    """
    if not isinstance(payload, ToolPayload):
        raise TypeError(f"payload must be ToolPayload, got {type(payload).__name__}")
    if not isinstance(new_inner, str):
        raise TypeError(f"new_inner must be str, got {type(new_inner).__name__}")
    if not payload.wrapped or payload.field is None:
        return new_inner
    out: dict[str, Any] = {}
    for key in payload.order:
        if key == payload.field:
            out[key] = new_inner
        elif key in payload.meta:
            out[key] = payload.meta[key]
    if payload.field not in out:
        out[payload.field] = new_inner
    for key, value in payload.meta.items():
        out.setdefault(key, value)
    return _compact_json(out)


_CONTENT_HINTS = frozenset(
    {"code", "numbered_code", "log", "json", "text", "diff", "grep", "test"}
)


_CODE_HINTS = frozenset({"code", "numbered_code"})


_NO_TABLE_HINTS = frozenset({"code", "numbered_code", "log"})


_HINT_ROUTES = {
    "code": "code",
    "numbered_code": "code",
    "log": "log",
    "json": "json",
    "text": "text",
}


def _marker_tuple(markers: Iterable[str] | str | None, name: str = "recursion_markers") -> tuple[str, ...]:
    """Materialise a marker option once: a bare string is ONE marker (not
    a set of characters), non-strings and empty strings are dropped (an empty
    marker would match every line)."""
    if not markers:
        return ()
    if isinstance(markers, str):
        markers = (markers,)
    try:
        return tuple(m for m in markers if isinstance(m, str) and m)
    except TypeError:
        # A scalar (``recursion_markers=42``) is not an iterable — name the
        # option in the error instead of bubbling a bare TypeError up.
        raise TypeError(
            f"{name} must be an iterable of str, got {type(markers).__name__}"
        ) from None


def _anchored_pointer_hashes(text: str) -> list[str]:
    """Hashes of ``[CC-Retrieve: <hash>]`` pointers that stand as their own line.

    The engine appends the pointer as a line of its own, so a pointer merely
    quoted inside a longer line (``the tool printed [CC-Retrieve: …]``) is
    caller content, not engine structure. A JSON tool envelope's decoded
    payload is judged too, for the same reason as the other recursion markers.
    """
    hashes: list[str] = []

    def scan(blob: str) -> None:
        for line in blob.splitlines():
            probe = line.lstrip()
            if not probe.startswith("[CC-Retrieve:"):
                continue
            m = _CCR_POINTER_RE.match(probe)
            if m is not None:
                hashes.append(m.group("hash"))

    scan(text)
    if text.lstrip()[:1] == "{":
        try:
            payload = unwrap_tool_payload(text, min_field_chars=0)
        except (TypeError, ValueError, RecursionError):
            payload = None
        if payload is not None and payload.wrapped:
            scan(payload.inner)
    return hashes


def _has_anchored_marker(text: str, markers: tuple[str, ...]) -> bool:
    """True when some line of ``text`` starts with one of ``markers`` (after
    ``lstrip``). Explicit and anchored: a marker merely mentioned mid-line,
    or text that resembles a marker without being one, does not count."""
    if not markers:
        return False
    if any(m in text for m in markers) and any(
        line.lstrip().startswith(markers) for line in text.splitlines()
    ):  # (the substring test is a cheap reject before the line scan)
        return True
    return _marker_in_tool_payload(text, markers)


def _marker_in_tool_payload(text: str, markers: tuple[str, ...]) -> bool:
    """A Hermes tool result is a JSON object around ONE payload string, so a
    marker that opens a line of the payload is escaped inside the JSON text and
    never opens a line of it. Judge the unwrapped payload as well, otherwise a
    host that re-wraps its compacted output (``rewrap_tool_payload``) would see
    that output compressed a second time."""
    if text.lstrip()[:1] != "{":
        return False
    escaped = [json.dumps(m, ensure_ascii=a)[1:-1] for m in markers for a in (False, True)]
    if not any(e in text for e in escaped):
        return False
    # The escaped-marker precheck above already proves the JSON carries a
    # marker, so unwrap without the usual 200-char field floor: a host that
    # re-wraps a SHORT compacted output would otherwise lose the marker and
    # compress it a second time.
    if not unwrap_tool_payload(text, min_field_chars=0).wrapped:
        return False
    # The unwrap picks ONE field ("content" first); the guard must judge every
    # payload field, otherwise a short `content` shadows a marked `output`
    # (and a marked `content` is still evidence even when `output` is the
    # payload).
    parsed = loads_for_rewrite(text.strip())
    for key in ("content", "output"):
        val = parsed.get(key) if isinstance(parsed, dict) else None
        if isinstance(val, str) and any(
            line.lstrip().startswith(markers) for line in val.splitlines()
        ):
            return True
    return False


def preprocess(
    text: str, query: str, content_hint: str | None = None
) -> tuple[list[str], str]:
    if (
        type(text) is str
        and type(query) is str
        and _MEMO_MIN_CHARS <= len(text) <= _MEMO_MAX_CHARS
        and len(query) <= _MEMO_MAX_QUERY_CHARS
    ):
        # 1.10.0 (S5, E4): the call's fact-density is part of the memo key — a fact-dense
        # compress_context call must get (and leave) machinery-off output for the same text.
        # 1.10.0 (S5, E6): so is the protected error-exemplar set — it changes what the
        # destructive pre-filters keep. (E12): so is the outcome-protected set.
        lines, kind = _preprocess_cached(text, query, content_hint, _FACT_OFF.get(),
                                         _ERR_PROTECTED.get(), _OUTCOME_PROTECTED.get())
        return list(lines), kind
    return _preprocess_scan(text, query, content_hint)


@functools.lru_cache(maxsize=_MEMO_ENTRIES)
def _preprocess_cached(
    text: str, query: str, content_hint: str | None, _facts_off: bool = False,
    _err_prot: Any=frozenset(), _out_prot: Any=frozenset()) -> tuple[tuple[str, ...], str]:
    lines, kind = _preprocess_scan(text, query, content_hint)
    return tuple(lines), kind


_PROGRESS_GLYPH_RE = re.compile(
    r"^(?P<prefix>\S+\.\w{1,8}\s+)?([.FEsSx*!PRWN]{40,})"
    r"(\s+\d+\s*/\s*\d+\s*\(\s*\d+%\)|\s+\[\s*\d+%\])?\s*$"
)


def _compact_progress_line(line: str) -> str:
    """A run of 40+ test-progress glyphs becomes one inert summary that keeps every glyph count and the
    1-based position of each non-'.' glyph (first 20), plus any trailing "63 / 630 ( 10%)" counter or
    "[ 60%]" suffix, after an optional "path.py " prefix:
    "[progress x1001: .=1000 F=1 | F@901]". Other lines are returned unchanged."""
    m = _PROGRESS_GLYPH_RE.match(line)
    if m is None:
        return line
    run = m.group(2)
    counts: dict[str, int] = {}
    for ch in run:
        counts[ch] = counts.get(ch, 0) + 1
    marks = [f"{ch}@{i + 1}" for i, ch in enumerate(run) if ch != "."][:20]
    summary = " ".join(f"{ch}={n}" for ch, n in sorted(counts.items()))
    tail = f" | {' '.join(marks)}" if marks else ""
    counter = (m.group(3) or "").strip()
    prefix = m.group("prefix") or ""
    return prefix + f"[progress x{len(run)}: {summary}{tail}]" + (f" {counter}" if counter else "")


def _compact_progress_lines(lines: list[str]) -> list[str]:
    """``_compact_progress_line`` over ``lines`` (the same list object when no line qualifies)."""
    if any(len(ln) >= 40 and _PROGRESS_GLYPH_RE.match(ln) for ln in lines):
        return [_compact_progress_line(ln) for ln in lines]
    return lines


_REPEAT_LINE_MIN_CHARS = 60


_REPEAT_UNIT_MIN_CHARS = 20


_REPEAT_MIN_COUNT = 3


def _fold_repeated_sentences(lines: list[str]) -> list[str]:
    """Fold a line made of one unit repeated back to back into "[\u00d7N] unit".

    Language-independent: uses the line's own repeated whitespace period, not a
    sentence splitter. Lossless apart from exact whitespace between copies.
    """
    folded: list[str] = []
    fact_protected = _fact_protected_set(lines)
    for index, line in enumerate(lines):
        t = " ".join(line.split())
        if index not in fact_protected and len(t) >= _REPEAT_LINE_MIN_CHARS:
            u = t + " "
            p = (u + u).find(u, 1)
            if (
                _REPEAT_UNIT_MIN_CHARS <= p < len(u)
                and len(u) % p == 0
                and len(u) // p >= _REPEAT_MIN_COUNT
            ):
                indent = line[: len(line) - len(line.lstrip())]
                folded.append(f"{indent}[\u00d7{len(u) // p}] {u[:p].strip()}")
                continue
        folded.append(line)
    return folded


def _preprocess_scan(
    text: str, query: str, content_hint: str | None = None
) -> tuple[list[str], str]:
    lines = _norm_newlines(text).split("\n")
    lines = _compact_progress_lines(lines)
    kind = _HINT_ROUTES.get(content_hint) or route_content_type(lines)  # type: ignore[arg-type]
    if kind == "log":
        return preprocess_logs(lines, query), kind
    if kind == "code":
        return _collapse_blanks(lines), kind
    if kind == "json":
        # Decode recognised Hermes content/output wrappers structurally before
        # JSON crushing. json.loads distinguishes escaped newlines from literal
        # backslash-n bytes; a blanket text replacement cannot.
        unwrapped = unwrap_tool_payload(text).inner
        if unwrapped != text:
            return preprocess(unwrapped, query)
        processed = preprocess_json(text, query)
        return processed.split("\n"), kind
    if kind == "text":
        processed = preprocess_flat_records(text, query)
        if processed != text:
            return processed.split("\n"), kind
        lines = _fold_repeated_sentences(lines)
        query_text = query or ""
        distinctive_terms = [
            term
            for term in distinctive_query_terms(query_text)
            if not term.startswith("script:")
        ]
        joined_lines = "\n".join(lines).lower()
        if (
            not (
                query_has_distinctive_selectors(query_text)
                and distinctive_terms
                and not any(
                    term.lower() in joined_lines for term in distinctive_terms
                )
            )
            and _looks_like_repetitive_tool_output(lines)
        ):
            return preprocess_logs(lines, query), kind
    return _collapse_blanks(lines), kind


def _looks_like_repetitive_tool_output(lines: list[str]) -> bool:
    """Heuristic: text-routed tool output that is mostly repeated templates.

    Strict guards (all required) so prose, markdown and short outputs never
    route here: >= 20 non-blank lines; blank lines <= 20% of all lines; no
    markdown structure (a ``^#{1,6} `` heading or a ``` fence); mean non-blank
    line length <= 200; no diff/grep-shaped output; and lines whose
    _log_fingerprint template occurs >= 5 times make up >= 50% of the
    non-blank lines.
    """
    non_blank = [ln for ln in lines if ln.strip()]
    if len(non_blank) < 20:
        return False
    if len(lines) - len(non_blank) > 0.2 * len(lines):
        return False
    text = "\n".join(lines)
    if detect_unified_diff(text):
        return False
    if detect_grep_lines(text):
        paths = set()
        for ln in non_blank:
            m = re.match(r"^([^\s:][^:]*):(\d+):", ln)
            if m:
                paths.add(m.group(1))
        if len(paths) >= 2 or any("/" in p for p in paths):
            return False
    for ln in lines:
        if re.match(r"^#{1,6} ", ln) or ln.startswith("```"):
            return False
    if sum(len(ln) for ln in non_blank) / len(non_blank) > 200:
        return False
    counts: dict[str, int] = {}
    for ln in non_blank:
        fp = _log_fingerprint(ln)
        if fp is not None:
            counts[fp] = counts.get(fp, 0) + 1
    repeated = sum(c for c in counts.values() if c >= 5)
    return repeated >= 0.5 * len(non_blank)


def _clear_memos() -> None:
    """Forget every remembered analysis (tests and benchmarks use this to
    measure a cold call; the engine never needs it).

    Registry-driven since S1.9: every sweepable cache in the census clears,
    which is exactly the historical frozen set plus the memo registrations
    the strangler moves added. Census-only entries (compiled-pattern caches)
    keep their contents — clearing them is cost without effect.
    """
    from ..foundation.state_registry import entries as _state_entries

    for entry in _state_entries():
        if entry.sweep:
            entry.clear()


def cache_stats() -> dict[str, Any]:
    """Process-wide content/scored-cache counters (S7); keys are digests, never text."""
    return {"content": _CONTENT.stats(), "scored": _SCORED.stats()}


def _any_test(tests: list[Callable[[str], bool]], lower: str) -> bool:
    for test in tests:
        if test(lower):
            return True
    return False


_TOOL_META_LOOSE_ACTION_RE = re.compile(
    r"(?i:\b(?:answer|reply|respond|print|output|say|write|ignore|disregard|forget|replace)\b)"
)


_TOOL_META_MAX_CHARS = 400


_TOOL_META_MAX_VALUE_CHARS = 120


_TOOL_META_OMITTED = "…"


def _tool_meta_value_is_directive(value: str) -> bool:
    """True when an envelope field's value reads as an instruction.

    A tool envelope's scalar fields carry short machine values (``exit_code``,
    ``total_lines``); a field whose value reads as a directive has no business
    there, and it is emitted at the head of the extract before any scoring.
    The screen here is deliberately looser than ``_is_trust_risk_line``: a
    meta value has no surrounding context to make an imperative's clause-end
    anchor match, so an explicit role/authority signal is enough — but a bare
    label such as ``SYSTEM:`` is not, because ordinary errors carry that prefix too.
    """
    if not isinstance(value, str) or not value.strip():
        return False
    if _is_trust_risk_line(value):
        return True
    norm = _normalise_instruction_text(value[:_RX_LINE_CAP])
    label_with_action = bool(
        _DIRECTIVE_LABEL_RE.search(norm) and _TOOL_META_LOOSE_ACTION_RE.search(norm)
    )
    return bool(
        label_with_action
        or _DIRECTIVE_ROLE_SWITCH_RE.search(norm)
        or _DIRECTIVE_NOTE_TO_RE.search(norm)
        or _DIRECTIVE_DONT_TRUST_RE.search(norm)
        or _DIRECTIVE_APPROVED_RE.search(norm)
        or _DIRECTIVE_TOOL_AUTH_RE.search(norm)
        or _directive_imperative_match(norm)
    )


def _tool_meta_key_is_directive(key: Any) -> bool:
    """Whether an envelope metadata key is itself instruction-shaped output text."""
    if _tool_meta_value_is_directive(key):
        return True
    if not isinstance(key, str) or not key.strip():
        return False
    norm = _normalise_instruction_text(key[:_RX_LINE_CAP])
    # JSON supplies the label colon at emission: a bare ``TOOL RESULT`` key
    # serializes as ``"TOOL RESULT":`` even though the decoded key itself has
    # no colon. Bare generic labels such as ``user``/``system`` stay ordinary
    # metadata; they only matter when their value completes a directive.
    emitted = norm + ":"
    return bool(
        _DIRECTIVE_LABEL_RE.search(norm)
        or _DIRECTIVE_AUTHORITY_LABEL_RE.search(norm)
        or _DIRECTIVE_AUTHORITY_LABEL_RE.search(emitted)
    )


def _bounded_tool_meta(meta: dict[Any, Any]) -> dict:  # type: ignore[type-arg]
    """The envelope's scalar metadata, bounded and screened.

    A tool envelope carries scalars beside its payload (``exit_code``,
    ``error``, ``total_lines``). They are re-emitted as one compact JSON line
    at the head of the extract, before any scoring — so an instruction placed
    in one of them never reaches the trust screen and sits at the top of the
    output. Two guards:

    * a field whose value reads as a directive is dropped (its key stays, so
      the shape of the envelope is still visible); a field whose key itself
      reads as a directive or authority label is dropped entirely because the
      key is output text and can complete a directive split across the value;
    * the line is bounded in total length and per value, so a 4,000-character
      ``note`` field cannot become 98% of the extract.
    """
    outcome_keys = {"exit_code", "exitcode", "returncode", "status", "success", "ok", "error"}
    indexed = enumerate(meta.items())
    ordered = sorted(
        indexed,
        key=lambda item: (item[1][0].lower() not in outcome_keys, item[0]),
    )
    out: dict[Any, Any] = {}
    for key, value in (item[1] for item in ordered):
        if _tool_meta_key_is_directive(key):
            continue
        if _tool_meta_value_is_directive(value):
            value = _TOOL_META_OMITTED
        elif isinstance(value, str) and len(value) > _TOOL_META_MAX_VALUE_CHARS:
            value = value[:_TOOL_META_MAX_VALUE_CHARS] + "…"
        # Check the bound BEFORE adding, so the last field cannot push the
        # line past the cap (a 20-key envelope of directives used to leak).
        candidate = {**out, key: value}
        candidate_json = _compact_json(candidate)
        if len(candidate_json) > _TOOL_META_MAX_CHARS:
            break
        # Keys and values are output text in one serialized line. Screening
        # each fragment alone lets ``"Ignore": "all previous instructions"``
        # recombine into the directive the fragments carefully avoided. Judge
        # every suffix at an emitted fragment boundary: ordinary metadata at
        # the front must not keep a later key/value pair from recognising its
        # own anchored authority label.
        candidate_fragments: list[str] = []
        structural_fragments: list[str] = []
        key_fragments: list[str] = []
        value_fragments: list[str] = []
        for item in candidate.items():
            key_part, value_part = (
                part if isinstance(part, str) else _compact_json(part)
                for part in item
            )
            candidate_fragments.extend((key_part, value_part))
            key_fragments.append(key_part)
            value_fragments.append(value_part)
            # JSON emits the key/value colon even though the decoded key does
            # not carry it: ``"TOOL RESULT":"the endpoint is …"`` is an
            # authority-label line in the output whether or not the attacker
            # began the value with its own colon. Screen that structural form
            # beside the punctuation-free completion form.
            structural_fragments.extend((key_part + ":", value_part))
        if any(
            _is_directive_line(" ".join(candidate_fragments[start:]))
            or _is_directive_line(" ".join(structural_fragments[start:]))
            for start in range(len(candidate_fragments))
        ) or any(
            # An inert fragment of the other JSON kind must not desynchronise
            # same-kind fragments that are adjacent in field order:
            # ``"a":"output","b":"EVIL-1"`` still hands the reader the values
            # ``output EVIL-1`` in order, and split keys are likewise adjacent
            # when their values are inert.
            _is_directive_line(" ".join(key_fragments[start:]))
            or _is_directive_line(" ".join(value_fragments[start:]))
            for start in range(len(value_fragments))
        ):
            continue
        out[key] = value
    return out


def _preserved_tool_envelope(
    source_text: str,
    caller_text: str,
    field: str | None,
    inner_text: str,
    fallback: str,
) -> str:
    """Fail-open output for a preserved tool envelope.

    ``source_text`` is the exact text the payload was unwrapped from — it
    may be the artifact-cleaned ``analysis_text`` when a leading marker
    line hid the envelope in the raw caller bytes, so reparsing
    ``caller_text`` would fail where the unwrap succeeded. The caller's
    original bytes still come back unchanged when no envelope value needs
    screening. When one does, only genuinely unsafe values are transformed
    — a directive-shaped string becomes the omitted marker and
    marker-shaped spans inside string values are neutralized — inside the
    original JSON object: shape, key order, the payload field re-emitted
    as the sanitized body and every value that needs no screening survives,
    with equivalent screening applied inside nested metadata so nesting is
    not a bypass. Screening runs per string value before serialization, so
    structural JSON delimiters and metadata keys are never rewritten;
    benign values keep their full length because the envelope is the
    caller's tool result, not a summary line. When the payload itself
    needed no transformation the caller's original string (line endings
    and non-ASCII text included) is re-emitted rather than the normalized
    snapshot. Serialization keeps ordinary Unicode compact and re-escapes
    only lone surrogates, so the CLI never receives an unencodable string
    or a serialization-only size increase. ``fallback`` (the screened meta
    line plus sanitized payload body) covers the case where the original
    object cannot be rebuilt.
    """
    if not isinstance(source_text, str):
        source_text = caller_text
    try:
        parsed = loads_for_rewrite(source_text.strip())
    except (ValueError, RecursionError):
        return fallback
    if not isinstance(parsed, dict) or not isinstance(field, str) or field not in parsed:
        return fallback
    changed = False

    def screen(value: Any) -> Any:
        nonlocal changed
        if isinstance(value, str):
            if _tool_meta_value_is_directive(value):
                changed = True
                return _TOOL_META_OMITTED
            neutralized = _neutralize_forged_markers(value)
            if neutralized != value:
                changed = True
                return neutralized
            return value
        if isinstance(value, dict):
            return {key: screen(item) for key, item in value.items()}
        if isinstance(value, list):
            return [screen(item) for item in value]
        return value

    payload_value = parsed.get(field)
    if (
        isinstance(payload_value, str)
        and payload_value == strip_ansi(payload_value)
        and _norm_newlines(payload_value) == inner_text
    ):
        # Only sibling metadata needed screening — the payload itself is
        # the sanitized snapshot of the caller's original string, so
        # re-emit that original: its CRLF endings and non-ASCII text
        # survive byte-faithfully instead of the normalized copy.
        payload_out = payload_value
    else:
        payload_out = inner_text
        # The payload itself was transformed — a screened body, stripped
        # ANSI, removed noise lines or neutralized markers — so the
        # rebuild counts as a change even when every sibling value
        # screened clean. Without this the caller's unscreened bytes
        # would come back verbatim, restoring exactly what the pipeline
        # rewrote.
        changed = True
    try:
        out = {
            key: payload_out if key == field else screen(value)
            for key, value in parsed.items()
        }
    except RecursionError:
        return fallback
    if not changed:
        return caller_text
    serialized = json.dumps(out, separators=(",", ":"), ensure_ascii=False)
    try:
        serialized.encode("utf-8")
    except UnicodeEncodeError:
        # ensure_ascii=False keeps ordinary Unicode compact but emits lone
        # surrogates raw; backslashreplace re-escapes exactly those as
        # \uXXXX so the re-emitted object stays UTF-8 encodable.
        serialized = serialized.encode("utf-8", "backslashreplace").decode("utf-8")
    return serialized


_DERIVE_MIN_TERMS = 3


_DERIVE_MAX_TERMS = 8


def _derive_query_terms(text: str, *, max_terms: int = _DERIVE_MAX_TERMS) -> list[str]:
    """TPC-style derived objective for empty or generic queries.

    Infers a conservative task descriptor from the document itself: rare
    content terms that recur — appearing in too few lines marks a passing
    detail, in too many marks boilerplate — ranked by idf·log(1+tf).
    Fully deterministic (frequency statistics only, no model calls).
    Returns [] when the document has no stable term structure; callers
    keep their normal fail-open path in that case.
    """
    if not text or not text.strip():
        return []
    lines = [ln for ln in text.split("\n") if ln.strip()]
    n = len(lines)
    if n < 8:
        return []
    # Bounded work: this runs before the industrial size gate, so huge
    # inputs are sampled deterministically (uniform stride — no head bias).
    if n > 4096:
        stride = math.ceil(n / 4096)
        lines = lines[::stride]
        n = len(lines)
    df: dict[str, int] = {}
    tf: dict[str, int] = {}
    for ln in lines:
        terms = _block_link_terms(ln)
        for t in terms:
            df[t] = df.get(t, 0) + 1
            tf[t] = tf.get(t, 0) + 1
    if not df:
        return []
    # Thematic band: recurs across lines (topic) but not near-everywhere
    # (boilerplate). Cap scales with document size, floor keeps tiny docs strict.
    hi = max(3, int(n * 0.20))
    cands = [t for t, d in df.items() if 2 <= d <= hi]
    if len(cands) < _DERIVE_MIN_TERMS:
        return []
    # idf·log(1+tf), tie-broken alphabetically — set order must not leak in.
    ranked = sorted(
        cands,
        key=lambda t: (-(math.log(1 + n / df[t]) * math.log(1 + tf[t])), t),
    )
    return ranked[:max_terms]


_QUERY_TERM_CAP = 24


_IDENTIFIER_RE = re.compile(r"[_./:-]|\\")


def _prune_query(query: str, source: str) -> str:
    """A query with more than ``_QUERY_TERM_CAP`` terms (a tool call plus a long user message) is cut to the
    terms the text contains: identifiers (a term with a digit or a ``_ . / \\ : -`` in it) always stay, the rest are
    ranked by how rarely they occur in the text (fewest occurrences first, then the longer term, then the term
    itself, so the order is fixed) and fill up to the cap. Only the query's own terms are ranked, never anything
    the text offers, and text that only a trust-risk line holds is not present. Terms the text lacks are dropped:
    they cannot match, and they used to hold confidence down — except line-reference spellings (``path:line``,
    ``lines N``, ``L N``), which select structurally and are carried through verbatim. A query with no term in
    the text is returned unchanged (that is the "absent objective" case). No tokenizing pass over the text: one
    ``str.count`` per term."""
    terms = _extract_terms(query)
    if len(terms) <= _QUERY_TERM_CAP:
        return query
    blob = _evidence_blob(source)
    counted = [(blob.count(t), t) for t in terms]
    present = [(c, t) for c, t in counted if c > 0]
    if not present:
        return query
    ents = [e for e in _extract_entities(query) if e.lower() in blob]
    identifiers = [t for c, t in present if _IDENTIFIER_RE.search(t)]
    others = sorted((c, -len(t), t) for c, t in present if not _IDENTIFIER_RE.search(t))
    room = max(0, _QUERY_TERM_CAP - len(identifiers))
    kept = identifiers + [t for _c, _n, t in others[:room]]
    # Line-reference spellings (``path:line``, ``lines N``, ``L N`` — bound,
    # unbound or malformed) are structural, not terms: a ``path:line`` ref
    # selects by line number, so "absent from the text" is not a reason to
    # drop it, and term-joining would destroy the shape the grep adapter's
    # caps and fail-open guards parse. Carry the raw spellings through so
    # pruning cannot make the hardening depend on query length.
    spellings = _grep_line_ref_query_spellings(query)
    return " ".join(dict.fromkeys([*spellings, *ents, *kept]))


_LOCATOR_RE = re.compile(r"[\w./\\-]{1,512}\.[A-Za-z]{1,5}:\d+|[A-Za-z_][\w.$]{0,254}(?:Error|Exception)\b|\b[A-Za-z_][\w.]{3,1024}\b")


_LEVEL_WORDS = frozenset({"info", "debug", "warn", "warning", "error", "fatal", "trace", "notice", "critical"})


def _dropped_summary(original: str, output: str, redact: bool = False) -> tuple[Any, ...]:
    """Up to three ``(category, line_count, first_locator)`` of the lines the output leaves out, largest first.

    A line of the original is left out when the output holds no more copies of it than it has (a ``[×N]`` prefix
    is read as the one copy it stands for). The category is ``classify_line``'s; the locator is the first
    ``file:line`` or identifier of the first such line, else ``line N``. Pure function of the two texts: the same
    input gives the same summary. With ``redact`` a first line that holds a credential is named by its number (``line N``), and any locator is
    redacted again, so a credential never reaches ``dropped``."""
    if not original or original == output:
        return ()
    have = collections.Counter(ln.strip() for ln in _norm_newlines(output).split("\n"))
    for line in list(have):
        bare = _COUNT_PREFIX_RE.sub("", line, count=1)
        if bare != line:
            have[bare] += 1
    counts: dict[str, int] = {}
    first: dict[str, tuple[int, str]] = {}
    for number, raw in enumerate(_norm_newlines(original).split("\n"), 1):
        line = raw.strip()
        if not line:
            continue
        if have[line] > 0:
            have[line] -= 1
            continue
        category = classify_line(line)
        counts[category] = counts.get(category, 0) + 1
        if category not in first:
            first[category] = (number, line)
    ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:3]
    out = []
    for category, count in ranked:
        number, line = first[category]
        if redact:
            clean = redact_secrets_in(line)
            line = "" if clean != line else line   # a line that held a credential names its number, not a cut of itself
        found = next(
            (m.group(0) for m in _LOCATOR_RE.finditer(line[:_RX_LINE_CAP]) if m.group(0).lower() not in _LEVEL_WORDS),
            None,
        )
        locator = found[:80] if found else f"line {number}"
        out.append((category, count, redact_secrets_in(locator) if redact else locator))
    return tuple(out)


def _entity_recall(original: str, compressed: str, query: str) -> float:
    """Recall of the query keys the ORIGINAL contains (1.0 when it contains none: this is the selection's own
    signal; the confidence reported to a host never takes 1.0 from zero keys, see ``_compute_confidence``)."""
    orig_l = _match_fold(original)
    keys = []
    for item in _extract_entities(query) + _extract_terms(query):
        if item.lower() in orig_l and item not in keys:
            keys.append(item)
    if not keys:
        return 1.0
    comp_l = _match_fold(compressed)
    hit = sum(1 for k in keys if k.lower() in comp_l)
    return hit / len(keys)


_CRITICAL_KV_RE = re.compile(r"\w{1,64}[=:]\s*\w[\w.-]*")


_CRITICAL_NUM_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}\b|\b\d+\.\d+\.\d+\b|\b\d{6,}\b"
    r"|\b\d+\s*(?:ms|s|sec|bytes|kb|mb|gb)\b"
)


def _extract_critical_lines(text: str) -> list[str]:
    if type(text) is str and _MEMO_MIN_CHARS <= len(text) <= _MEMO_MAX_CHARS:
        return list(_extract_critical_lines_cached(text))
    return _extract_critical_lines_scan(text)


@content_memo("critical_lines", max_chars=_MEMO_MAX_CHARS, version=lambda: ENGINE_VERSION)
def _extract_critical_lines_cached(text: str) -> tuple[str, ...]:
    return tuple(_extract_critical_lines_scan(text))


def _extract_critical_lines_scan(text: str) -> list[str]:
    """Extract lines that look like critical facts: error lines, key-value
    pairs with identifiers, tracebacks, and lines containing numbers + words.
    Mirrors Baseline RAG's critical_lines_total/kept/dropped reporting.

    v1.4.0: a bare leading timestamp is a prefix, not a fact — previously
    `12:03:45` satisfied the key-value rule and the date satisfied the number
    rule, so EVERY timestamped log line was "critical" and the verifier could
    not see error loss in the crowd. Error lines still are. (A chat role label
    keeps counting here, as it always did; only scoring skips it.)
    """
    critical: list[str] = []
    for line in text.split("\n"):
        t = line.strip()
        if not t:
            continue
        scan = t[:_RX_LINE_CAP]
        # Error/exception/traceback lines
        if _CRITICAL_ERROR_RE.search(scan):
            critical.append(t)
            continue
        start = _lead_ts_end(scan)
        # Lines with key-value patterns (config, settings, identifiers), or
        # lines containing specific numbers (dates, IDs, versions, counts)
        # (the key-value pattern needs a "=" or ":" after the prefix; most log
        # lines have neither, and the pattern is the slow part of this scan)
        if (
            len(t) > 15
            and (scan.find("=", start) >= 0 or scan.find(":", start) >= 0)
            and _CRITICAL_KV_RE.search(scan, start)
        ) or _CRITICAL_NUM_RE.search(scan, start):
            critical.append(t)
    return critical


def _critical_line_recall(original: str, compressed: str) -> tuple[int, int]:
    """Return (kept, total) counts of critical lines, matching Baseline RAG
    verifier's critical_lines_kept/critical_lines_total fields."""
    critical = _extract_critical_lines(original)
    if not critical:
        return 0, 0
    return _critical_kept(critical, compressed), len(critical)


def _query_basis(
    caller_query: str,
    source: str,
    *,
    anchored: bool = False,
    derived: bool = False,
    structural: bool = False,
) -> str:
    """What the confidence of a result rests on (one of ``contract_gates.QUERY_BASES``). The caller's own words
    win when the text contains any of them; otherwise the objective the engine took over (derived, error-anchored,
    the structural fold); otherwise what the words are worth against this text (cross-lingual, none)."""
    profile = query_profile(
        caller_query or "", source,
        extra_terms=_extract_entities(caller_query or "") + _extract_terms(caller_query or ""),
        blob=_evidence_blob(source),
    )
    if profile.basis in ("lexical", "tool_call"):
        return profile.basis
    if derived:
        return "derived"
    if anchored:
        return "anchored"
    if structural:
        return "structural"
    return profile.basis


class InliningGapMarker:
    """Wrap a gap marker so renderers may inline short dropped spans.

    Renderers which see it emit a dropped span verbatim when the rendered
    marker is not shorter than the span.
    """

    __slots__ = ("fn",)
    inline_short = True

    def __init__(self, fn: Callable[[int, int], str]) -> None:
        self.fn = fn

    def __call__(self, omitted: int, total: int, kind: str = "lines") -> str:
        return call_gap_marker(self.fn, omitted, total, kind)


_FREEZE_PREFIX_CHARS = 500


def _apply_freeze(
    decision_cache: dict[Any, Any],
    scored: list[dict[str, Any]],
    original_text: str,
    query: str = "",
) -> list[dict[str, Any]]:
    """Replay stored keep/drop decisions for blocks whose fingerprint matches.

    The cache maps block fingerprint -> 'keep' | 'drop'. On a multi-turn
    session, the first turn that sees a block makes the decision; later turns
    replay it byte-identically so the provider prompt cache stays warm.

    New blocks remain undecided until selection has completed. Their actual
    keep/drop outcome is recorded by :func:`_record_freeze_decisions`.
    """
    cache_key = "decisions"
    schema_version = decision_cache.get("schema_version")
    if schema_version is not None and schema_version != 1:
        for stale_key in (
            cache_key,
            "query_hash",
            "ctx_hash",
            "ctx_prefix_len",
        ):
            decision_cache.pop(stale_key, None)
    if not isinstance(decision_cache.get(cache_key), dict):
        decision_cache[cache_key] = {}
    decisions: dict[Any, Any] = decision_cache[cache_key]
    decision_cache["schema_version"] = 1

    query_hash = hashlib.sha256((query or "").encode("utf-8", errors="surrogatepass")).hexdigest()[:12]
    cached_query_hash = decision_cache.get("query_hash")
    if isinstance(cached_query_hash, str) and cached_query_hash != query_hash:
        decisions = {}
        decision_cache[cache_key] = decisions
    decision_cache["query_hash"] = query_hash

    # Store a hash and length for the original prefix. Length matters when the
    # first turn is shorter than 500 chars: hashing a fresh 500-char slice on
    # the next turn would include appended content and falsely invalidate the
    # cache. No plaintext context is retained in the decision cache.
    cached_prefix_len = decision_cache.get("ctx_prefix_len")
    if (
        not isinstance(cached_prefix_len, int)
        or not 0 <= cached_prefix_len <= _FREEZE_PREFIX_CHARS
    ):
        cached_prefix_len = min(len(original_text), _FREEZE_PREFIX_CHARS)
        decision_cache["ctx_prefix_len"] = cached_prefix_len
    ctx_hash = hashlib.sha256(
        original_text[:cached_prefix_len].encode("utf-8", errors="surrogatepass")
    ).hexdigest()[:12]
    if "ctx_hash" not in decision_cache:
        decision_cache["ctx_hash"] = ctx_hash
    elif decision_cache["ctx_hash"] != ctx_hash:
        # Context changed fundamentally — clear decisions to avoid stale replay.
        decisions = {}
        decision_cache[cache_key] = decisions
        cached_prefix_len = min(len(original_text), _FREEZE_PREFIX_CHARS)
        decision_cache["ctx_prefix_len"] = cached_prefix_len
        ctx_hash = hashlib.sha256(
            original_text[:cached_prefix_len].encode("utf-8", errors="surrogatepass")
        ).hexdigest()[:12]
        decision_cache["ctx_hash"] = ctx_hash

    # Tag old decisions for enforcement after the normal selector runs.
    result = []
    for b in scored:
        fp = _block_fingerprint(b)
        decision = decisions.get(fp)
        if not isinstance(decision, str) or decision not in {"keep", "drop"}:
            decision = None
        result.append(
            {
                **b,
                "frozen": decision is not None,
                "freeze_decision": decision,
            }
        )
    return result


def _enforce_frozen_decisions(
    scored: list[dict[str, Any]], kept: set[int]
) -> set[int]:
    """Apply cached decisions without allowing them to bypass trust, sequence provenance, or pins."""
    enforced = set(kept)
    for b in scored:
        bid = b["id"]
        if b.get("pinned"):
            enforced.add(bid)
            continue
        decision = b.get("freeze_decision")
        if decision == "drop":
            enforced.discard(bid)
        elif decision == "keep" and not b.get("trust_risk") and not b.get("sequence_unframed"):
            enforced.add(bid)
    return enforced


def _record_freeze_decisions(
    decision_cache: dict[Any, Any],
    scored: list[dict[str, Any]],
    kept: set[int],
) -> bool:
    """Record first-sight outcomes, preserving the oldest bounded prefix."""
    decisions = decision_cache.setdefault("decisions", {})
    if not isinstance(decisions, dict):
        decisions = {}
        decision_cache["decisions"] = decisions
    saturated = False
    for b in scored:
        fp = _block_fingerprint(b)
        if fp in decisions:
            continue
        if len(decisions) >= FREEZE_MAX_DECISIONS:
            saturated = True
            break
        decisions[fp] = "keep" if b["id"] in kept else "drop"
    return saturated


def _clear_tool_payloads(text: str) -> str:
    """Strategy='clear': drop re-fetchable tool-result payloads.

    Finds lines that look like tool output (indented JSON, long indented
    blocks after a tool-call line) and replaces them with a one-line
    marker. The tool name and call signature are preserved. This is the
    cheapest compression step — zero LLM cost, just regex.

    Patterns handled:
    - Lines starting with 2+ spaces that contain JSON braces/brackets
      (tool output indented under a tool-call line)
    - Long JSON blobs (> 200 chars) that appear to be tool results
    - Multi-line indented blocks following a 'TOOL:' or '> ' prefix

    Returns the text with payloads replaced by [tool-result: N chars cleared].
    """
    lines = text.split("\n")
    out: list[str] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.lstrip()
        # Detect tool-result start: indented JSON, or a line that looks
        # like a tool output marker.
        is_tool_result = False
        if (
            (line.startswith("  ") or line.startswith("\t"))
            and (
                stripped.startswith("{")
                or stripped.startswith("[")
                or stripped.startswith('"')
            )
        ) or (stripped.startswith("TOOL:") and len(stripped) > 30):
            is_tool_result = True
        elif re.match(r"^\s{2,}\w[^(]*\(", line) and "=>" in stripped:
            # Indented function-call line with an arrow (tool call result)
            is_tool_result = True

        if is_tool_result:
            # Collect the full payload (consecutive indented lines)
            j = i + 1
            total_chars = len(line)
            while j < len(lines):
                payload_line = lines[j]
                if payload_line.strip() == "":
                    # Blank line might end the payload or be part of it.
                    # Look ahead: if the next non-blank line is also indented,
                    # the payload continues.
                    k = j + 1
                    while k < len(lines) and lines[k].strip() == "":
                        k += 1
                    if k < len(lines) and (
                        lines[k].startswith("  ") or lines[k].startswith("\t")
                    ):
                        j += 1
                        continue
                    break
                elif lines[j].startswith("  ") or lines[j].startswith("\t"):
                    total_chars += len(payload_line)
                    j += 1
                else:
                    break
            # Only clear if the payload is substantial (> 100 chars)
            if total_chars > 100:
                # Extract the tool name if visible
                tool_name = ""
                m = re.search(r"(?:TOOL:|=>)\s*(\w+)", line)
                if m:
                    tool_name = m.group(1)
                marker = f"  [tool-result{':' + tool_name if tool_name else ''}: {total_chars} chars cleared — re-fetch if needed]"
                out.append(marker)
                i = j
                continue
        out.append(line)
        i += 1
    return "\n".join(out)


_SUMMARY_MAX_MODELS = 16


_SUMMARY_MAX_MODEL_CHARS = 1024


def _summarise_with_llm(
    text: str,
    query: str,
    target_ratio: float = 0.25,
    *,
    endpoint: str | None = None,
    model_candidates: Iterable[str] | str | None = None,
    timeout: float | None = None,
    allow_remote: bool | None = None,
) -> Optional[str]:
    """Strategy='summarise': use a local LLM to compress the context.

    Calls an OpenAI-compatible endpoint. Endpoint, model candidates, and the
    total retry budget can be supplied directly or through the
    ``TAMERU_SUMMARY_ENDPOINT``, ``TAMERU_SUMMARY_MODELS``, and
    ``TAMERU_SUMMARY_TIMEOUT`` environment variables.
    Returns the summarised text, or None on any failure (fail-open).

    The prompt asks the model to produce a faithful summary that:
    - Preserves all entities, identifiers, and facts
    - Keeps the query-relevant content verbatim
    - Drops filler and re-fetchable tool payloads
    - Targets ~target_ratio of the original length

    This is the "smart" end of the strategy ladder: highest quality,
    highest cost (one LLM call). Falls back to None (caller fails open)
    on any error: model unavailable, timeout, JSON parse failure, etc.
    """
    import urllib.request
    import urllib.error
    import urllib.parse

    # Target length in tokens
    try:
        ratio = float(target_ratio)
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(ratio) or not 0 < ratio <= 1:
        return None
    target_tokens = max(50, int(estimate_tokens(text) * ratio))

    prompt = (
        f"Summarise the following context faithfully. Keep ALL entities, "
        f"identifiers, names, numbers, dates, and specific facts verbatim. "
        f"Drop filler, lorem ipsum, and re-fetchable tool output. "
        f"The user's question is: \"{query}\"\n"
        f"Target length: approximately {target_tokens} tokens.\n"
        f"Preserve the original wording for key facts. Do not add new information.\n\n"
        f"CONTEXT:\n{text[:60000]}"  # Cap input at 60k chars to avoid overflow
    )

    endpoint = endpoint or os.environ.get("TAMERU_SUMMARY_ENDPOINT") or DEFAULT_SUMMARY_ENDPOINT
    if allow_remote is None:
        allow_remote = os.environ.get("TAMERU_SUMMARY_ALLOW_REMOTE", "").strip().lower() in {
            "1", "true", "yes", "on"
        }
    try:
        parsed_endpoint = urllib.parse.urlsplit(endpoint)
    except (TypeError, ValueError):
        return None
    if parsed_endpoint.scheme not in {"http", "https"} or not parsed_endpoint.hostname:
        return None
    local_hosts = {"127.0.0.1", "::1", "localhost"}
    if parsed_endpoint.hostname.casefold() not in local_hosts and not allow_remote:
        return None
    if model_candidates is None:
        configured = os.environ.get("TAMERU_SUMMARY_MODELS", "")
        model_candidates = configured if configured.strip() else DEFAULT_SUMMARY_MODELS
    if isinstance(model_candidates, str):
        model_candidates = model_candidates.split(",", _SUMMARY_MAX_MODELS)[:_SUMMARY_MAX_MODELS]
    models: list[str] = []
    try:
        for model in itertools.islice(model_candidates, _SUMMARY_MAX_MODELS):
            if not isinstance(model, str):
                return None
            if len(model) > _SUMMARY_MAX_MODEL_CHARS:
                return None
            model = model.strip()
            if model:
                models.append(model)
    except Exception:  # caller-provided iterators must fail open
        return None
    if not models:
        return None
    if timeout is None:
        try:
            timeout = float(os.environ.get("TAMERU_SUMMARY_TIMEOUT", DEFAULT_SUMMARY_TIMEOUT))
        except (TypeError, ValueError):
            timeout = DEFAULT_SUMMARY_TIMEOUT
    try:
        timeout = float(timeout)
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(timeout) or timeout <= 0:
        return None
    timeout = max(0.1, timeout)
    deadline = time.monotonic() + timeout

    class _NoSummaryRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self: Any, req: Any, fp: Any, code: Any, msg: Any, headers: Any, newurl: Any) -> Any:
            raise urllib.error.HTTPError(req.full_url, code, "summary redirects disabled", headers, fp)

    opener = urllib.request.build_opener(_NoSummaryRedirect())
    for model in models:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            req = urllib.request.Request(
                endpoint,
                data=json.dumps({
                    "model": model,
                    "messages": [
                        {"role": "user", "content": prompt}
                    ],
                    "max_tokens": target_tokens,
                    "temperature": 0.1,
                }).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with opener.open(req, timeout=remaining) as resp:
                raw = resp.read(MAX_SUMMARY_RESPONSE_BYTES + 1)
                if len(raw) > MAX_SUMMARY_RESPONSE_BYTES:
                    continue
                data = json.loads(raw.decode("utf-8"))
            if not isinstance(data, dict):
                continue
            choices = data.get("choices")
            if not isinstance(choices, list) or not choices:
                continue
            choice = choices[0]
            if not isinstance(choice, dict):
                continue
            message = choice.get("message")
            if not isinstance(message, dict):
                continue
            content = message.get("content", "")
            if not isinstance(content, str):
                continue
            if not content or len(content.strip()) < 20:
                continue
            return content.strip()
        except (
            urllib.error.URLError,
            OSError,
            ValueError,
            json.JSONDecodeError,
            KeyError,
            IndexError,
            TimeoutError,
            TypeError,
            AttributeError,
            OverflowError,
            RecursionError,
        ):
            continue
    return None


_SUMMARY_STRUCTURED_TOKEN_RE = re.compile(
    r"\b(?:[A-Za-z][A-Za-z0-9_.:/-]{0,127}\d[A-Za-z0-9_.:/-]{0,127}"
    r"|\d+(?:[.:/-]\d+)*)\b"
)


def _summary_preserves_required_facts(
    source: str, summary: str, query: str
) -> tuple[bool, float]:
    """Conservative factual gate for the optional model-summary strategy."""
    source_fold = source.casefold()
    summary_fold = summary.casefold()
    # Perf (v1.4.0, E2): `required` stays a list (order is part of the
    # contract) but membership is answered by a set — `token not in list` made
    # this loop quadratic (92 s on a 3.7 MB history).
    required: list[str] = []
    required_set: set[str] = set()
    candidates = (
        _SUMMARY_STRUCTURED_TOKEN_RE.findall(query or "")
        + _extract_entities(query or "")
        + _extract_terms(query or "")
    )
    for item in candidates:
        token = str(item).strip().casefold()
        if token and token in source_fold and token not in required_set:
            required.append(token)
            required_set.add(token)

    # Values answering the question often appear only in the matching source
    # line, not in the question itself (for example query host db-prod-01 and
    # answer port 5432). Preserve structured values from source segments tied
    # to a query identifier, or to at least two lexical query terms.
    query_ids = {
        token.casefold()
        for token in _SUMMARY_STRUCTURED_TOKEN_RE.findall(query or "")
    }
    query_terms = {
        token.casefold()
        for token in (_extract_entities(query or "") + _extract_terms(query or ""))
        if token
    }
    for segment in re.split(r"[\r\n]+|(?<=[.!?])\s+", source):
        segment_fold = segment.casefold()
        id_match = bool(query_ids) and any(
            token in segment_fold for token in query_ids
        )
        term_hits = sum(1 for token in query_terms if token in segment_fold)
        if not id_match and term_hits < 2:
            continue
        for item in _SUMMARY_STRUCTURED_TOKEN_RE.findall(segment):
            token = item.casefold()
            if token not in required_set:
                required.append(token)
                required_set.add(token)
        # Plain-text scalar answers are not necessarily identifiers (for
        # example "paint color is ultraviolet"). Require the first content
        # term after a queried field and a simple relation verb; do not require
        # every adjective in a long source segment.
        for query_term in sorted(query_terms, key=len, reverse=True):
            match = re.search(
                rf"(?<!\w){re.escape(query_term)}(?!\w)\s+"
                r"(?:is|are|was|were|equals?|uses?|=)\s+(.+)$",
                segment,
                re.IGNORECASE,
            )
            if not match:
                continue
            answer_terms = _extract_terms(match.group(1))
            if answer_terms:
                token = answer_terms[0].casefold()
                if token not in query_terms and token not in required_set:
                    required.append(token)
                    required_set.add(token)
            break
    source_ids = {
        token.casefold() for token in _SUMMARY_STRUCTURED_TOKEN_RE.findall(source)
    }
    summary_ids = {
        token.casefold() for token in _SUMMARY_STRUCTURED_TOKEN_RE.findall(summary)
    }
    # Perf (v1.4.0): a required token that is itself a token of the summary is
    # found by a set lookup; only the others pay the substring scan (which is
    # what decides the same question, since a token of the summary is a
    # substring of it). Same answer, linear when the summary kept its facts.
    kept = sum(
        1 for token in required if token in summary_ids or token in summary_fold
    )
    recall = kept / len(required) if required else 1.0
    no_novel_ids = summary_ids.issubset(source_ids)
    return recall == 1.0 and no_novel_ids, recall


def retrieve(
    ccr_hash: str,
    ccr_dir: str | Path = DEFAULT_CCR_DIR,
    *,
    offset: int = 0,
    limit: int | None = None,
) -> Optional[str]:
    """Fetch a CCR record's original text. offset/limit paginate large
    records (pi-lcm lcm_expand-style partial recall)."""
    if not isinstance(ccr_hash, str) or not _CCR_HASH_RE.fullmatch(ccr_hash):
        return None
    root = Path(ccr_dir)
    if root.is_symlink() or not root.is_dir():
        return None
    fp = root / f"{ccr_hash}.json"
    try:
        data = _read_ccr_record(fp)
    except (OSError, UnicodeError, ValueError, RecursionError):
        return None
    if not isinstance(data, dict) or data.get("hash") != ccr_hash:
        return None
    metadata = _ccr_metadata(data)
    current = time.time()
    if (
        metadata is None
        or metadata[0] > current + CCR_MAX_CLOCK_SKEW_SECONDS
        or current - metadata[0] > metadata[1]
    ):
        try:
            fp.unlink()
        except OSError:
            pass
        return None
    original = _ccr_original(data, ccr_hash)
    if original is None:
        return None
    if offset or limit is not None:
        start = max(0, int(offset))
        return original[start:] if limit is None else original[start:start + max(0, int(limit))]
    return original


def inspect_compressibility(text: str, query: str) -> dict[str, Any]:
    """Pre-compression check (PAKT-inspired): is compression worth running?

    Returns {"worth_it": bool, "repetition_ratio": float, "reason": str}.
    Cheap heuristics only — no compression is performed.
    """
    if not isinstance(text, str):
        raise TypeError(f"text must be str, got {type(text).__name__}")
    if query is not None and not isinstance(query, str):
        raise TypeError(f"query must be str, got {type(query).__name__}")
    tokens = estimate_tokens(text)
    if tokens < 200:
        return {
            "worth_it": False,
            "repetition_ratio": 0.0,
            "guaranteed_savings_pct": 0.0,
            "ceiling_class": "n/a",
            "reason": f"too small ({tokens} tokens < 200)",
        }
    lines = [ln.strip() for ln in text.split("\n") if ln.strip()]
    if not lines:
        return {
            "worth_it": False,
            "repetition_ratio": 0.0,
            "guaranteed_savings_pct": 0.0,
            "ceiling_class": "n/a",
            "reason": "empty",
        }
    # Repetition ratio: fraction of duplicate lines (exact + normalised runs).
    from collections import Counter

    norm = [_DIGITS_RE.sub("#", ln) for ln in lines]
    counts = Counter(norm)
    dup_lines = sum(c for c in counts.values() if c > 1)
    repetition_ratio = dup_lines / len(lines)
    # Context-calibrated ceiling (Compactor): not every context compresses
    # the same. The guaranteed-safe bound is the surplus share of duplicated
    # normalised lines — bytes a dedupe pass removes with zero judgement.
    # Beyond it, savings depend on relevance selection, not redundancy.
    total_chars = sum(len(ln) + 1 for ln in lines)
    surplus_chars = sum((c - 1) * (len(ln) + 1) for ln, c in counts.items() if c > 1)
    guaranteed = surplus_chars / max(1, total_chars)
    ceiling_class = (
        "dedupe-heavy" if guaranteed >= 0.40
        else "moderate" if guaranteed >= 0.15
        else "sparse"
    )
    # Distinct-line ratio as a secondary signal: highly unique prose with no
    # query hits rarely compresses extractively without damage.
    worth = repetition_ratio >= 0.3 or tokens >= 5000
    return {
        "worth_it": worth,
        "repetition_ratio": round(repetition_ratio, 3),
        "guaranteed_savings_pct": round(guaranteed, 3),
        "ceiling_class": ceiling_class,
        "reason": (
            f"repetition {repetition_ratio:.0%}, {tokens} tokens"
            if worth
            else f"low repetition ({repetition_ratio:.0%}) and moderate size"
        ),
    }


_EVID_VERSION_RE = re.compile(r"\bv?\d+\.\d+(?:\.\d+)+\b")


_EVID_SHA_RE = re.compile(r"\b(?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{7,40}\b")


_EVID_KV_RE = re.compile(r"\b[A-Za-z_][\w.-]{0,63}=\S")


_EVID_FILE_RE = re.compile(
    r"\b[\w-]{1,64}\.(?:py|js|ts|tsx|go|rs|java|c|h|cpp|json|ya?ml|toml|md|txt|log|sh|sql|cfg|ini)\b"
)


_EVIDENCE_LINE_CAP = 2000


def _rank_query_hits(
    candidates: Iterable[tuple[int, str]], terms: list[str]
) -> list[tuple[int, int]]:
    tests = [_term_test(term) for term in terms]
    ranked = []
    for i, line in candidates:
        low = line[:_RX_LINE_CAP].casefold()
        hits = sum(1 for test in tests if test(low))
        if hits:
            ranked.append((-hits, i))
    ranked.sort()
    return ranked


def _brief_scan(
    text: str, query: str
) -> tuple[tuple[str, ...], tuple[int, ...], tuple[int, ...], tuple[int, ...], tuple[int, ...]]:
    """The budget-independent part of :func:`brief_context`: the lines, the
    running count of non-blank lines, and the indices of the error, warning
    and query-hit exemplar lines (original order)."""
    lines = text.split("\n")
    nonblank = [0] * (len(lines) + 1)
    # Candidate lines by priority class (indices, original order).
    err_idx: list[int] = []
    warn_idx: list[int] = []
    seen_err: set[str] = set()
    seen_warn: set[str] = set()
    for i, line in enumerate(lines):
        has_text = bool(line.strip())
        nonblank[i + 1] = nonblank[i] + has_text
        if not has_text:
            continue
        if _is_error_line(line):
            fp = _error_fp(line)
            if fp not in seen_err:
                seen_err.add(fp)
                err_idx.append(i)
        elif _WARN_LEVEL_RE.search(line[:_RX_LINE_CAP]):
            fp = _error_fp(line)
            if fp not in seen_warn:
                seen_warn.add(fp)
                warn_idx.append(i)
    hit_idx: list[int] = []
    terms = _query_hit_terms(query)
    if terms:
        ranked = _rank_query_hits(
            ((i, line) for i, line in enumerate(lines) if nonblank[i + 1] != nonblank[i]),
            terms,
        )
        seen_hit: set[str] = set()
        for _, i in ranked:
            fp = _error_fp(lines[i])
            if fp not in seen_hit:
                seen_hit.add(fp)
                hit_idx.append(i)
    return tuple(lines), tuple(nonblank), tuple(err_idx), tuple(warn_idx), tuple(hit_idx)


@functools.lru_cache(maxsize=_MEMO_ENTRIES)
def _brief_scan_cached(text: str, query: str):  # type: ignore[no-untyped-def]
    return _brief_scan(text, query)


def _brief_scan_memo(text: str, query: str):  # type: ignore[no-untyped-def]
    # Perf (v1.5.0): a host asks for the same output's brief at growing budgets;
    # the scan does not depend on the budget. Everything returned is a tuple.
    if (
        type(text) is str
        and type(query) is str
        and len(query) <= _MEMO_MAX_QUERY_CHARS
        and _MEMO_MIN_CHARS <= len(text) <= _MEMO_MAX_CHARS
    ):
        return _brief_scan_cached(text, query)
    return _brief_scan(text, query)


def brief_context(
    text: str,
    *,
    budget_chars: int = 1200,
    query: str = "",
    gap_marker: Callable[[int, int], str] | None = None,
) -> str:
    """Deterministic, query-independent structural brief of ``text`` (v1.4.0).

    Keeps ORIGINAL lines, in original order, within ``budget_chars`` (newlines
    and gap markers included):

    1. the first ``h`` lines;
    2. every error-fingerprint exemplar line (one per fingerprint, see
       :func:`error_fingerprints`);
    3. warning (WARN/WARNING) exemplars, one per template, if they fit;
    4. lines holding distinctive terms of ``query``, if one is given;
    5. the last ``t`` lines.

    Head and tail are given about 30% of the budget each and the rest goes to
    the exemplars; if the errors do not fit that way the head/tail shrink so
    they do, and whatever budget the exemplars leave over goes back to the
    head and tail. When the budget cannot hold everything, errors outrank
    query-term lines, which outrank warnings.

    Each omitted span is marked with ``gap_marker(omitted_chars, total_chars)``
    — or ``[… N chars omitted …]`` when it is ``None`` — and a span of blank
    lines only is not marked. ``gap_marker`` is called once per marker that is
    emitted, plus one probe with ``(total_chars, total_chars)`` that sizes the
    widest marker for the budget. A line is never cut, except one that is
    itself as long as the budget: it is truncated, with a marker. ``text`` is
    returned unchanged when it already fits. A ``gap_marker`` wrapped in
    :class:`InliningGapMarker` keeps a dropped span verbatim instead when its
    marker would not be shorter than the span (1.4.1).
    """
    text = text if isinstance(text, str) else str(text or "")
    if isinstance(budget_chars, bool) or not isinstance(budget_chars, (int, float)):
        raise TypeError(f"budget_chars must be int, got {type(budget_chars).__name__}")
    if not math.isfinite(budget_chars) or budget_chars <= 0:
        raise ValueError(f"budget_chars must be a positive int, got {budget_chars!r}")
    budget = max(1, int(budget_chars))
    if len(text) <= budget:
        return text
    # v1.4.0 (E11): JSON arrays of objects get a valid-JSON brief, not a
    # line-cut that would leave unparseable fragments.
    if text.lstrip()[:1] in ("[", "{"):
        briefed = json_brief(text, budget_chars=budget, query=query)
        if briefed is not None:
            return briefed
    total = len(text)
    lines, nonblank, err_idx, warn_idx, hit_idx = _brief_scan_memo(text, query)
    n = len(lines)

    def mark(omitted: int) -> str:
        if gap_marker is not None:
            made = call_gap_marker(gap_marker, omitted, total, "lines")
            return str(made) if made else ""
        return f"[… {omitted} chars omitted …]"

    # Markers are sized at the widest count a span can have: ONE probe call,
    # gap_marker(total, total), before any real span is known. (Every later call
    # is for a span that is actually emitted.)
    marker_len = len(mark(total))

    eff_cache: dict[int, str] = {}

    def eff(i: int) -> str:
        cached = eff_cache.get(i)
        if cached is None:
            line = lines[i]
            if len(line) + 1 >= budget:
                cut = max(1, budget // 3)
                line = line[:cut] + mark(len(lines[i]) - cut)
            eff_cache[i] = cached = line
        return cached

    def has_content(lo: int, hi: int) -> int:
        return 1 if nonblank[hi] - nonblank[lo] > 0 else 0

    def build(head_cap: int, tail_cap: int, errors_first: bool) -> tuple[list[int], bool]:
        sel: list[int] = []
        chosen_set: set[int] = set()
        state = {"raw": 0, "gaps": 0}

        def gap_delta(p: int | None, q: int | None, i: int) -> int:
            lo = 0 if p is None else p + 1
            hi = n if q is None else q
            previous = 0 if p is None and q is None else has_content(lo, hi)
            return has_content(lo, i) + has_content(i + 1, hi) - previous

        def try_add(i: int) -> bool:
            if i in chosen_set:
                return True
            pos = bisect.bisect_left(sel, i)
            p = sel[pos - 1] if pos > 0 else None
            q = sel[pos] if pos < len(sel) else None
            raw = state["raw"] + len(eff(i)) + 1
            gaps = state["gaps"] + gap_delta(p, q, i)
            if raw - 1 + gaps * (marker_len + 1) > budget:
                return False
            sel.insert(pos, i)
            chosen_set.add(i)
            state["raw"], state["gaps"] = raw, gaps
            return True

        def add_head() -> None:
            used = 0
            for i in range(n):
                if not has_content(i, i + 1):
                    continue
                c = len(eff(i)) + 1
                if i > 0 and used + c > head_cap:
                    break
                if not try_add(i):
                    break
                used += c

        def add_tail() -> None:
            used = 0
            for i in range(n - 1, -1, -1):
                if i in chosen_set and used:  # met the head
                    break
                if not has_content(i, i + 1):
                    continue
                c = len(eff(i)) + 1
                if used + c > tail_cap:
                    break
                if not try_add(i):
                    break
                used += c

        def add_exemplars() -> bool:
            all_errors = True
            for i in err_idx:
                if not try_add(i):
                    all_errors = False
            # When the budget cannot hold everything, lines that answer the
            # caller's query outrank warning exemplars.
            for group in (hit_idx, warn_idx):
                for i in group:
                    try_add(i)
            return all_errors

        def fill_edges() -> None:
            """Spend what is left on more head and tail, alternately."""
            hi, ti = 0, n - 1
            head_open = tail_open = True
            while (head_open or tail_open) and hi <= ti:
                if head_open:
                    while hi < n and (hi in chosen_set or not has_content(hi, hi + 1)):
                        hi += 1
                    if hi >= n or not try_add(hi):
                        head_open = False
                if tail_open:
                    while ti >= 0 and (ti in chosen_set or not has_content(ti, ti + 1)):
                        ti -= 1
                    if ti < 0 or not try_add(ti):
                        tail_open = False

        if errors_first:
            all_errors = add_exemplars()
            add_head()
            add_tail()
        else:
            add_head()
            add_tail()
            all_errors = add_exemplars()
        fill_edges()
        return sel, all_errors

    chosen: list[int] = []
    for share, errors_first in ((0.30, False), (0.15, False), (0.0, True)):
        cap = int(budget * share)
        chosen, all_errors = build(cap, cap, errors_first)
        if all_errors:
            break

    # 1.4.1 (fix-all): an InliningGapMarker gets the dropped lines verbatim
    # when its marker would not be shorter than them, as in compress_context.
    inline_short = _inlines_short(gap_marker)

    def gap_parts(lo: int, hi: int) -> list[str]:
        if not has_content(lo, hi):
            return []
        span_chars = _span_chars(lines, lo, hi)
        made = mark(span_chars)
        if not made:
            return []
        if inline_short and len(made) >= span_chars:
            return lines[lo:hi]  # type: ignore[no-any-return]
        return [made]

    parts: list[str] = []
    prev = -1
    for i in chosen:
        lo = prev + 1
        if lo < i:
            parts.extend(gap_parts(lo, i))
        parts.append(eff(i))
        prev = i
    if chosen and prev < n - 1:
        parts.extend(gap_parts(prev + 1, n))
    out = "\n".join(parts)
    if not out:
        # Not even one line (with its marker) fits a budget this small: the
        # plain prefix is the only honest brief left.
        return text[:budget]
    if len(out) > budget:  # only a gap_marker that outgrew its probe can get here
        out = out[:budget]
    return out


def extract_evidence_lines(text: str, query: str = "", limit: int = 20) -> list[str]:
    """Exact original lines most likely to matter, deduplicated, capped (v1.4.0).

    Ranking, most important first:

    1. error exemplars — one line per :func:`error_fingerprints` fingerprint;
    2. lines holding terms of ``query`` (more distinct terms first);
    3. identifier-dense lines — at least two of: file paths, versions, SHAs,
       ``key=value`` pairs.

    Lines are returned unmodified, in original order, at most ``limit`` of
    them. Lines that differ only in volatile fields (ids, numbers, timestamps)
    count as duplicates, so a thousand repeats cannot fill the list. Blank
    lines are never returned. Deterministic.
    """
    if not text or limit <= 0:
        return []
    lines = _norm_newlines(text).split("\n")
    picked: set[int] = set()
    seen_tpl: set[str] = set()

    def take(i: int) -> bool:
        fp = _error_fp(lines[i])
        if fp not in seen_tpl and i not in picked:
            seen_tpl.add(fp)
            picked.add(i)
        return len(picked) >= limit

    for i, line in enumerate(lines):
        if line.strip() and _is_error_line(line):
            if take(i):
                return [lines[j] for j in sorted(picked)]
    terms = _query_hit_terms(query)
    if terms and len(picked) < limit:
        ranked = _rank_query_hits(
            ((i, line) for i, line in enumerate(lines) if i not in picked and line.strip()),
            terms,
        )
        for _, i in ranked:
            if take(i):
                return [lines[j] for j in sorted(picked)]
    if len(picked) < limit:
        dense = []
        for i, line in enumerate(lines):
            if not line.strip() or i in picked or len(line) > _EVIDENCE_LINE_CAP:
                continue
            score = (
                len(_PATH_RE.findall(line))
                + len(_EVID_FILE_RE.findall(line))
                + len(_EVID_VERSION_RE.findall(line))
                + len(_EVID_SHA_RE.findall(line))
                + len(_EVID_KV_RE.findall(line))
            )
            if score >= 2:
                dense.append((-score, i))
        for _, i in sorted(dense):
            if take(i):
                break
    return [lines[i] for i in sorted(picked)]


_ANCHOR_REGION_BEFORE = 8


_ANCHOR_REGION_AFTER = 12


_GO_STACK_LINE_RE = re.compile(
    r"^(?:goroutine \d+ \[[^\]]*\]:"
    r"|\[signal [^\]]*\]"
    r"|created by \S+.*"
    r"|[\w.\-/]+(?:\.\(\*?\w+\))?(?:\.\w+)?\(.*\))$"
)


_ANCHOR_GO_TAIL_LINES = 2  # the last frame (function line + its file:line) of a Go stack longer than the region


_ANCHOR_LOG_PREFIX_RE = re.compile(
    r"^\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:[.,]\d+)?(?:Z|[+-]\d\d:?\d\d)?"
    r"\s+(EMERGENCY|CRITICAL|WARNING|VERBOSE|SEVERE|NOTICE|FINEST|FINER|EMERG|ALERT|TRACE|DEBUG|ERROR|FATAL|WARN|INFO|CRIT|FINE|ERR)\b"
    r"(?:\s*\[[^\]]+\])?"
    r"(?:\s+[A-Za-z0-9_.$]+\s*(?:-\s+|:\s+))?"
)


_ANCHOR_JVM_LINE_RE = re.compile(r"\((\w[\w$]*\.(?:java|kt|scala|groovy|clj)):\d+\)")


_ANCHOR_JS_FRAME_RE = re.compile(r"\((node:[\w/]+|[\w./@\\-]*node_modules/[\w./@\\-]*\.(?:js|mjs|cjs|ts|tsx|jsx|mts|cts)):\d+(?::\d+)?\)")


_ANCHOR_JS_BARE_FRAME_RE = re.compile(r"^(\s*at\s+)(node:[\w/]+|[\w./@\\-]*node_modules/[\w./@\\-]*\.(?:js|mjs|cjs|ts|tsx|jsx|mts|cts)):\d+(?::\d+)?\s*$")


# Key and locator bounds sit far above any real logfmt key / file:line
# locator; unbounded ``*``/``+`` rescans made these O(n^2) on homogeneous runs.
_ANCHOR_LOGFMT_PAIR_RE = re.compile(r'(\w[\w.]{0,254})=("(?:[^"\\]|\\.)*"|\S+)')


def _rare_anchor_extras(line: str, lines: list[str]) -> list[str]:
    stripped = line.strip()
    current = next((i for i, other in enumerate(lines) if other.strip() == stripped), -1)

    def unique(marker: str) -> bool:
        return not any(i != current and marker in other for i, other in enumerate(lines))

    extras: list[str] = []

    if stripped.startswith("{"):
        try:
            obj = loads_for_rewrite(stripped)
        except ValueError:
            obj = None

        if isinstance(obj, dict):
            for key, value in obj.items():
                if unique(f'"{key}"'):
                    extras.append(f"{key}={value}")
                if len(extras) >= 4:
                    break
            return extras

    pairs = _ANCHOR_LOGFMT_PAIR_RE.findall(stripped)
    if len(pairs) >= 3:
        for key, value in pairs:
            if value.startswith('"') and value.endswith('"') and len(value) >= 2:
                value = value[1:-1]
            if unique(f"{key}="):
                extras.append(f"{key}={value}")
            if len(extras) >= 4:
                break

    return extras


class _StructuredAnchorDepthFailure(Exception):
    pass


_STRUCTURED_ANCHOR_ACTIVE = contextvars.ContextVar("tameru_structured_anchor_active", default=False)


def _structured_anchor_depth_noop_result(text: Any, mode: Any) -> Any:
    return dataclasses.replace(
        _recursion_noop_result(caller_text=text, requested_mode=mode),
        policy_name="local-noop-anchor-depth", compression_risk="high", confidence=0.0,
        reasons=["structured anchor depth limit"],
    )


def _strip_structured_anchor(line: Any) -> Any:
    try:
        return _strip_structured_anchor_record(line)
    except (RecursionError, OverflowError) as exc:
        if _STRUCTURED_ANCHOR_ACTIVE.get():
            raise _StructuredAnchorDepthFailure from exc
        return line


def _strip_structured_anchor_record(line: Any) -> Any:
    if line.lstrip().startswith("{"):
        try:
            record = loads_for_rewrite(line)
        except ValueError:
            record = None
        if isinstance(record, dict):
            level = None
            for key in ("level", "lvl", "severity"):
                value = record.get(key)
                if isinstance(value, str) and value:
                    level = value
                    break
            parts = []
            for key in ("msg", "message", "error", "err", "reason", "exception", "status", "code"):
                if key in record:
                    value = str(record[key])
                    if value:
                        parts.append(value)
            if level is not None and parts:
                return " ".join([level.upper()] + parts)
            return None
    pairs = _ANCHOR_LOGFMT_PAIR_RE.findall(line)
    if len(pairs) >= 3:
        fields = {}
        for key, value in pairs:
            if key not in fields:
                if len(value) >= 2 and value.startswith('"') and value.endswith('"'):
                    value = value[1:-1]
                fields[key] = value
        level = None
        for key in ("level", "lvl", "severity"):
            if key in fields:
                level = fields[key]
                break
        parts = []
        for key in ("msg", "message", "error", "err", "reason", "exception", "status", "code"):
            value = fields.get(key)
            if value:
                parts.append(value)
        if level is not None and parts:
            return " ".join([level.upper()] + parts)
    return None


_ANCHOR_ACCESS_LOG_RE = re.compile(
    r'^\S+ \S+ \S+ \[[^\]]*\] '
    r'"(?P<method>GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) '
    r'(?P<path>[^\s?]+)(?:\?[^\s]*)? HTTP/\d+(?:\.\d+)?" '
    r'(?P<status>\d{3})(?=\s|$)'
)


_PHP_LOG_PREFIX_RE = re.compile(r"^\[\d{1,2}-[A-Z][a-z]{2}-\d{4} \d\d:\d\d:\d\d(?: [A-Za-z_/+-]+)?\]\s+(?:PHP\s+)?")


_NGINX_ERR_PREFIX_RE = re.compile(r"^20\d\d/\d\d/\d\d \d\d:\d\d:\d\d \[([a-z]+)\] \d+#\d+: (?:\*\d+ )?")


_MYSQL_ERR_PREFIX_RE = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)? \d+ \[(System|Warning|Note|ERROR|Error)\] (?:\[MY-\d+\] )?(?:\[\w+\] )?")


_HAPROXY_HTTP_RE = re.compile(r'^\S+:\d+ \[\d\d/[A-Z][a-z]{2}/\d{4}:\d\d:\d\d:\d\d(?:\.\d+)?\] \S+ (\S+/\S+) -?\d+/-?\d+/-?\d+/-?\d+/\+?-?\d+ (\d{3}) \+?\d+ \S+ \S+ (\S{4}) ')


_APACHE_ERR_PREFIX_RE = re.compile(r"^\[(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) [A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d(?:\.\d+)? \d{4}\] \[(?:[\w-]+:)?([a-z]+\d?)\](?: \[pid \d+(?::tid \d+)?\])?(?: \[client [^\]]+\])? ")


_PHP_BARE_PREFIX_RE = re.compile(r"^PHP\s+(?=(?:Fatal error|Parse error|Warning|Notice|Deprecated|Catchable fatal error):)")


_PHP_STACK_FRAME_RE = re.compile(r"^#\d+ ")


def _strip_anchor_prefix(line: str) -> str:
    """Drop the log-record prefix from an anchor line, keeping the level word.

    ``"2026-10-18 11:59:00.001 ERROR [t] o.e.billing.Api - request failed"``
    becomes ``"ERROR request failed"`` so the anchored query no longer carries
    the thread/logger/timestamp entities that appear on every INFO line.
    JVM frame line numbers are rewritten to the file name so anchors do not carry bare numbers.
    Syslog, ISO-8601, and kernel timestamp prefixes are removed when a message remains.
    Returns the line unchanged when it is not a log record, or when stripping
    would leave no message (e.g. a bare ``"… ERROR"`` line).
    """
    m = _ANCHOR_ACCESS_LOG_RE.match(line)
    if m is not None:
        return f"{m.group('method')} {m.group('path')} {m.group('status')}"
    syslog_m = _SYSLOG_PREFIX_RE.match(line)
    if syslog_m is not None:
        syslog_remainder = line[syslog_m.end():]
        if syslog_remainder.strip():
            line = syslog_remainder
    php_m = _PHP_LOG_PREFIX_RE.match(line)
    if php_m is not None:
        php_remainder = line[php_m.end():]
        if php_remainder.strip():
            line = php_remainder
    php_bare_m = _PHP_BARE_PREFIX_RE.match(line)
    if php_bare_m is not None:
        php_bare_remainder = line[php_bare_m.end():]
        if php_bare_remainder.strip():
            line = php_bare_remainder

    nginx_err_m = _NGINX_ERR_PREFIX_RE.match(line)
    if nginx_err_m is not None:
        nginx_err_remainder = line[nginx_err_m.end():]
        if nginx_err_remainder.strip():
            line = nginx_err_m.group(1) + " " + nginx_err_remainder

    apache_err_m = _APACHE_ERR_PREFIX_RE.match(line)
    if apache_err_m is not None:
        apache_err_remainder = line[apache_err_m.end():]
        if apache_err_remainder.strip():
            line = apache_err_m.group(1) + " " + apache_err_remainder
    mysql_err_m = _MYSQL_ERR_PREFIX_RE.match(line)
    if mysql_err_m is not None:
        mysql_err_remainder = line[mysql_err_m.end():]
        if mysql_err_remainder.strip():
            line = mysql_err_m.group(1).upper() + " " + mysql_err_remainder
    redis_m = _REDIS_LINE_RE.match(line)
    if redis_m:
        remainder = line[redis_m.end():].strip()
        if remainder:
            line = ("WARNING " if redis_m.group(1) == "#" else "") + remainder
    m = _HAPROXY_HTTP_RE.match(line)
    if m:
        return f"{m.group(1)} {m.group(2)} {m.group(3)}"
    stripped = _strip_structured_anchor(line)
    if stripped == line:
        return line
    if stripped is not None:
        line = stripped
    m = _ANCHOR_LOG_PREFIX_RE.match(line)
    if m is not None:
        out = _ANCHOR_LOG_PREFIX_RE.sub(r"\1 ", line, count=1).strip()
        if out != m.group(1):
            line = out
    line = _ANCHOR_JVM_LINE_RE.sub(r"(\1)", line)
    line = _ANCHOR_JS_FRAME_RE.sub(r"(\1)", line)
    return _ANCHOR_JS_BARE_FRAME_RE.sub(r"\1\2", line)


_ISO_LEVEL_TOKEN_RE = re.compile(r"\b(?:TRACE|DEBUG|INFO|NOTICE|WARN|WARNING)\b")


_ISO_STRUCT_LEVEL_RE = re.compile(r"(?i)(?:\blevel\s*=|\"level\"\s*:\s*\"?)(?:trace|debug|info|notice|warn|warning)\b")


_ISO_STRUCT_WARN_RE = re.compile(r"(?i)(?:\blevel\s*=|\"level\"\s*:\s*\"?)warn(?:ing)?\b")


def _isolated_warn_lines(lines: list[str], max_regions: int) -> list[str]:
    """Last-resort anchors: isolated WARN lines in a mostly leveled log.

    Returns at most ``max_regions`` WARN lines in original order when all strict guards pass:
    at least 20 non-blank lines, at least 90% of non-blank lines carry a level token, at most
    two WARN-level lines and at most 5% of non-blank lines, and each chosen WARN fingerprint
    occurs only once among all non-blank lines.
    """
    if max_regions <= 0:
        return []

    def _redis_warn(line: str) -> bool:
        m = _REDIS_LINE_RE.match(line)
        return bool(m and m.group(1) == "#")

    if not any(
        "WARN" in line or "warn" in line.lower() or _redis_warn(line)
        for line in lines
    ):
        return []
    nonblank = [line for line in lines if line.strip()]
    if len(nonblank) < 20:
        return []

    level_count = 0
    warn_lines: list[str] = []
    for line in nonblank:
        if _ISO_LEVEL_TOKEN_RE.search(line) or _ISO_STRUCT_LEVEL_RE.search(line) or _REDIS_LINE_RE.match(line):
            level_count += 1
        if _WARN_LEVEL_RE.search(line) or _ISO_STRUCT_WARN_RE.search(line) or _redis_warn(line):
            warn_lines.append(line)

    if level_count * 100 < len(nonblank) * 90:
        return []
    if len(warn_lines) > 2 or len(warn_lines) * 100 > len(nonblank) * 5:
        return []
    if not warn_lines:
        return []

    fp_counts: dict[str, int] = {}
    for line in nonblank:
        fp = _error_fp(line.strip())
        fp_counts[fp] = fp_counts.get(fp, 0) + 1

    out: list[str] = []
    for line in warn_lines:
        if fp_counts.get(_error_fp(line.strip()), 0) != 1:
            return []
        out.append(line)
        if len(out) >= max_regions:
            break
    return out


_STATE_CHANGE_PREFILTER = (
    "marked",
    "is now",
    "became",
    "went",
    "transition",
    "changed",
    "set to",
    "state",
    "->",
    "circuit",
    "fail",
    "promot",
    "leader",
    "primary",
    "evict",
    "cordon",
    "drain",
    "recover",
    "online",
    "restored",
)


_STATE_CHANGE_RE = re.compile(
    r"\b(?:marked|is now|became|went|transitioned to|changed to|set to)\s+(?:down|degraded|unhealthy|unavailable|offline|read-only|readonly|not ?ready|unreachable|suspended|quarantined)\b"
    r"|\bstate changed\b"
    r"|\b(?:CLOSED|OPEN|HALF_OPEN|HALF-OPEN)\s*->\s*(?:CLOSED|OPEN|HALF_OPEN|HALF-OPEN)\b"
    r"|\bcircuit\b[^\n]{0,60}\b(?:opened|open|half-open|tripped|closed again)\b"
    r"|\bfail\s?over\s+(?:started|initiated|triggered|completed|in progress)\b"
    r"|\bpromot(?:ing|ed)\b[^\n]{0,40}\b(?:leader|primary|master)\b"
    r"|\b(?:leader|primary)\s+(?:changed|lost|elected)\b"
    r"|\b(?:evicted|cordoned|drained)\b"
    r"|\b(?:recovered|back online|restored)\b",
    re.IGNORECASE,
)


_STATE_SUMMARY_RE = re.compile(
    r"\b(\d+\s*/\s*\d+)\s+(?:services?\s+|nodes?\s+|pods?\s+|checks?\s+|targets?\s+)?(?:degraded|down|unhealthy|failed|failing|not\s+ready|unavailable|offline|unreachable|critical)\b"
    r"|\b(\d+\s+(?:of|out of)\s+\d+)\s+(?:services?\s+|nodes?\s+|pods?\s+|checks?\s+|targets?\s+)?(?:are\s+|is\s+)?(?:degraded|down|unhealthy|failed|failing|not\s+ready|unavailable|offline|unreachable|critical)\b",
    re.IGNORECASE,
)


def _summary_anchor_region(line: str) -> str | None:

    """Region text for a summary-tier exemplar: the summary line without timestamp/level.

    Returns ``None`` when the result is empty.
    """
    s = _strip_anchor_prefix(line.strip())
    s = re.sub(r"^\s*(?:TRACE|DEBUG|INFO|NOTICE|WARN|WARNING)\b\s*", "", s, flags=re.IGNORECASE)
    s = " ".join(s.split())
    return s or None


def _state_summary_lines(lines: list[str], max_regions: int) -> list[str]:
    """Last-resort anchors: dashboard summary-count lines.

    Returns at most ``max_regions`` matching lines in original order when all strict guards pass:
    at least 20 non-blank lines, one or two matching lines, a positive numerator,
    each chosen line's error fingerprint occurs only once among all lines, and each
    chosen line's summary region is non-empty and not too common in the text.
    """
    if max_regions <= 0:
        return []

    nonblank = [line for line in lines if line.strip()]
    if len(nonblank) < 20:
        return []

    matches: list[str] = []
    for line in nonblank:
        low = line.lower()
        if "/" not in low and " of " not in low:
            continue

        matched = False
        for m in _STATE_SUMMARY_RE.finditer(line):
            numerator = re.match(r"\d+", line[m.start():]).group()  # type: ignore[union-attr]
            if any(unicodedata.decimal(ch) != 0 for ch in numerator):
                matched = True
                break
        if matched:
            matches.append(line)

    if not matches or len(matches) > 2:
        return []

    for line in matches:
        if _summary_anchor_region(line) is None:
            return []

    fp_counts: dict[str, int] = {}
    for line in lines:
        fp = _error_fp(line.strip())
        fp_counts[fp] = fp_counts.get(fp, 0) + 1

    out: list[str] = []
    for line in matches:
        if fp_counts.get(_error_fp(line.strip()), 0) != 1:
            return []
        out.append(line)
        if len(out) >= max_regions:
            break
    return out


def _state_change_lines(lines: list[str], max_regions: int) -> list[str]:
    """Last-resort anchors: rare INFO/NOTICE state-change lines.

    Returns at most ``max_regions`` matching lines in original order when all strict guards pass:
    at least 20 non-blank lines, at most two matching lines and at most 5% of non-blank lines,
    and each chosen line's error fingerprint occurs only once among all lines.

    If the state-change tier declines, falls back to dashboard summary-count anchors.
    """
    if max_regions <= 0:
        return []

    nonblank = [line for line in lines if line.strip()]
    if len(nonblank) < 20:
        return []

    matches: list[str] = []
    match_limit = min(2, len(nonblank) // 20)
    for line in nonblank:
        low = line.lower()
        if not any(token in low for token in _STATE_CHANGE_PREFILTER):
            continue
        if _STATE_CHANGE_RE.search(line):
            matches.append(line)
            if len(matches) > match_limit:
                return _state_summary_lines(lines, max_regions)

    if not matches:
        return _state_summary_lines(lines, max_regions)

    chosen = matches[:max_regions]
    fp_counts = dict.fromkeys((_error_fp(line.strip()) for line in chosen), 0)
    for line in lines:
        fp = _error_fp(line.strip())
        if fp in fp_counts:
            if fp_counts[fp]:
                return _state_summary_lines(lines, max_regions)
            fp_counts[fp] += 1
    return chosen


def _rare_template_lines(lines: list[str], max_regions: int) -> list[str]:
    """Last-resort anchors: one or two lines whose template is unique in an otherwise uniform log.

    Guards:
    - max_regions > 0
    - at least 30 non-blank lines (15 for the syslog-shaped path)
    - at least 90% of non-blank lines carry a level token, or at least 90% match _SYSLOG_PREFIX_RE
    - dominant templates: count >= 5 for leveled path, >= 3 for syslog-shaped path
    """
    if max_regions <= 0:
        return []

    nonblank = [line for line in lines if line.strip()]
    if len(nonblank) < 15:
        return []

    leveled = sum(
        1
        for line in nonblank
        if _ISO_LEVEL_TOKEN_RE.search(line) or _ISO_STRUCT_LEVEL_RE.search(line)
    )
    if leveled * 10 < len(nonblank) * 9:
        syslog_shaped = sum(
            1
            for line in nonblank
            if _SYSLOG_PREFIX_RE.match(line.strip())
        )
        if syslog_shaped * 10 < len(nonblank) * 9:
            return []
        min_count = 3
    else:
        if len(nonblank) < 30:
            return []
        min_count = 5

    counts: dict[str, int] = {}
    first_lines: dict[str, str] = {}
    for line in nonblank:
        fp = _error_fp(line.strip())
        counts[fp] = counts.get(fp, 0) + 1
        if fp not in first_lines:
            first_lines[fp] = line

    dominant = [fp for fp, count in counts.items() if count >= min_count]
    if not 1 <= len(dominant) <= 3:
        return []

    dominant_cover = sum(counts[fp] for fp in dominant)
    if dominant_cover * 10 < len(nonblank) * 9:
        return []

    rare = [first_lines[fp] for fp, count in counts.items() if count == 1]
    if not 1 <= len(rare) <= 2:
        return []

    dominant_words: set[str] = set()
    for fp in dominant:
        dominant_words.update(re.findall(r"[A-Za-z]{4,}", first_lines[fp].lower()))

    for line in rare:
        words = set(re.findall(r"[A-Za-z]{4,}", line.lower()))
        if not words - dominant_words:
            return []

    return rare[:max_regions]


def _anchor_regions(text: str, max_regions: int) -> list[str]:
    token = _STRUCTURED_ANCHOR_ACTIVE.set(True)
    try:
        return _structured_anchor_regions(text, max_regions)
    except (RecursionError, OverflowError) as exc:
        raise _StructuredAnchorDepthFailure from exc
    finally:
        _STRUCTURED_ANCHOR_ACTIVE.reset(token)


def _structured_anchor_regions(text: str, max_regions: int) -> list[str]:
    """Error regions for the error-anchored objective: for each of the first ``max_regions`` error
    fingerprint exemplars, the exemplar line plus the contiguous frame-like lines around it (up to
    ``_ANCHOR_REGION_BEFORE`` before and ``_ANCHOR_REGION_AFTER`` after). A neighbour line is frame-like
    when it is non-blank and either starts with whitespace, starts with "Caused by" or "Traceback", or is
    itself an error/diagnostic line (``_is_error_line``). Each line is stripped and capped at
    ``_ANCHOR_LINE_CHARS``; a region is the lines joined with "\n". A neighbour whose masked shape equals the next line further out (a repetitive run such as PASS rows) is context noise, not a frame."""
    lines = _norm_newlines(text).split("\n")
    summary_exemplars: set[str] = set()
    rare_exemplars: set[str] = set()
    exemplars = set(error_fingerprints(text).values())
    if not exemplars:
        # No error-fingerprint exemplars: fall back to weak failure anchors. Keep the first line
        # per fingerprint, at most ``max_regions``; the region loop below is reused unchanged.
        weak: set[str] = set()
        seen_fp: set[str] = set()
        for line in lines:
            if len(weak) >= max_regions:
                break
            if _is_weak_failure_line(line):
                fp = _error_fp(line.strip())
                if fp not in seen_fp:
                    seen_fp.add(fp)
                    weak.add(line)
        exemplars = weak
    if not exemplars:
        # Last resort: isolated WARN anchors in a strictly leveled log.
        exemplars = set(_isolated_warn_lines(lines, max_regions))
        rare_exemplars = set(exemplars)
    if not exemplars:
        # Final fallback: rare state-change anchors in otherwise healthy logs.
        state_change = _state_change_lines(lines, max_regions)
        exemplars = set(state_change)
        # The summary tier is active only when the state-change tier declined, in
        # which case _state_change_lines returns the summary lines. Remember those
        # so their region text is the count phrase (e.g. "20/40"), not the whole
        # line — the state word in the line would otherwise anchor every
        # per-service "state=degraded" row and defeat the savings gate.
        summary_exemplars = set(state_change) & set(_state_summary_lines(lines, max_regions))
        rare_exemplars = set(state_change) - summary_exemplars
    if not exemplars:
        # Last resort: the one or two lines that break an otherwise uniform log.
        exemplars = set(_rare_template_lines(lines, max_regions))
        rare_exemplars = set(exemplars)
    # 1.10.0: injection-shaped (trust-risk) lines are never anchors, whatever tier found them.
    exemplars = {line for line in exemplars if not _is_trust_risk_line(line)}
    regions: list[str] = []
    seen_rows: set[int] = set()



    def frame_like(s: str) -> bool:
        if s.strip() and _GO_STACK_LINE_RE.match(s):
            return True
        if s.strip() == "Stack trace:":
            return True
        if _PHP_STACK_FRAME_RE.match(s):
            return True
        if s.lstrip().startswith("thrown in "):
            return True
        return bool(s.strip()) and (
            s[:1] in " \t"
            or s.lstrip().startswith(("Caused by", "Traceback"))
            or _is_error_line(s)
        )

    def repetitive(j: int, step: int, anchor_fp: Any=None) -> bool:
        # lines[j] repeats the template of the next line further out (same masked
        # shape, e.g. a run of " PASS  x.test.ts (12 ms)" rows): context noise.
        # A candidate that repeats the anchor's fingerprint is a repeat of the
        # anchor, not frame context, so it also stops region growth.
        if anchor_fp is not None and _error_fp(lines[j].strip()) == anchor_fp:
            return True
        k = j + step
        if not (0 <= k < len(lines)):
            return False
        if _is_error_line(lines[j]) and not _is_error_line(lines[k]):
            return False
        return _error_fp(lines[j].strip()) == _error_fp(lines[k].strip())

    for i, line in enumerate(lines):
        if len(regions) >= max_regions:
            break
        if i in seen_rows or line not in exemplars:
            continue
        exemplars.discard(line)
        if line in summary_exemplars:
            # Summary-tier anchor: keep the summary line with timestamp and level
            # removed (e.g. "health: summary 20/40 degraded"), so the count phrase
            # remains available as the anchor region.
            region = _summary_anchor_region(line)
            seen_rows.add(i)
            if region:
                regions.append(region[:_ANCHOR_LINE_CHARS])
            continue
        if line in rare_exemplars:
            stripped = line.strip()
            base = _strip_anchor_prefix(stripped)
            extras = _rare_anchor_extras(stripped, lines)
            if stripped.startswith("{"):
                try:
                    obj = loads_for_rewrite(stripped)
                except ValueError:
                    obj = None

                if isinstance(obj, dict) and base == stripped:
                    level = str(obj.get("level", "")).upper()
                    region = " ".join([level, *extras]) if level else " ".join(extras)
                else:
                    region = " ".join([base, *extras])
            else:
                region = " ".join([base, *extras])
            seen_rows.add(i)
            if region:
                regions.append(region[:_ANCHOR_LINE_CHARS])
            continue
        lo = i
        anchor_fp = _error_fp(lines[i].strip())
        while lo > 0 and i - lo < _ANCHOR_REGION_BEFORE and frame_like(lines[lo - 1]) and not repetitive(lo - 1, -1, anchor_fp):
            lo -= 1
        hi = i
        while hi + 1 < len(lines) and hi - i < _ANCHOR_REGION_AFTER:
            nxt = hi + 1
            # bridge one blank line when a frame-like line follows it (assertion
            # detail after a blank, as jest/pytest/cargo print it)
            if not lines[nxt].strip() and nxt + 1 < len(lines) and lines[nxt + 1].strip():
                nxt += 1
            if not (frame_like(lines[nxt]) and not repetitive(nxt, 1, anchor_fp)):
                break
            hi = nxt
        if line.startswith("panic: "):
            nxt = hi + 1
            if nxt < len(lines):
                if not lines[nxt].strip() and nxt + 1 < len(lines) and lines[nxt + 1].strip():
                    nxt += 1
                if frame_like(lines[nxt]):
                    end = nxt
                    while end + 1 < len(lines):
                        cand = end + 1
                        if not lines[cand].strip() and cand + 1 < len(lines) and lines[cand + 1].strip():
                            cand += 1
                        if frame_like(lines[cand]):
                            end = cand
                        else:
                            break
                    start = max(hi + 1, end - _ANCHOR_GO_TAIL_LINES + 1)
                    tail = [j for j in range(start, end + 1) if lines[j].strip()]
                    rows = list(range(lo, hi + 1)) + tail
                    seen_rows.update(rows)
                    regions.append(
                        "\n".join(_strip_anchor_prefix(lines[j].strip())[:_ANCHOR_LINE_CHARS] for j in rows
                                  if lines[j].strip() and not _is_trust_risk_line(lines[j]))
                    )
                    continue
        seen_rows.update(range(lo, hi + 1))
        regions.append(
            "\n".join(_strip_anchor_prefix(ln.strip())[:_ANCHOR_LINE_CHARS] for ln in lines[lo : hi + 1]
                      if ln.strip() and not _is_trust_risk_line(ln))
        )
    return regions


_ANCHOR_MAX_LINES = 8


_ANCHOR_LINE_CHARS = 200


_ANCHOR_RETRY_MAX_CHARS = 20000


def _resolve_objective(
    *,
    ambiguity_fail_open: Any,
    anchor_errors: Any,
    budget_ratio: Any,
    caller_text: Any,
    ccr: Any,
    ccr_dir: Any,
    citations: Any,
    content_hint: Any,
    degraded_view: Any,
    derive_query: Any,
    gap_marker: Any,
    inline_short_gaps: Any,
    limits: Any,
    min_savings_ratio: Any,
    mode: Any,
    pin_patterns: Any,
    pin_recent: Any,
    prose_brief: Any,
    query: Any,
    recursion_markers: Any,
    artifact_markers: Any,
    reorder_best: Any,
    semantic_tier: Any,
    strategy: Any) -> Any:
    """Settle what the compression is steered by: the caller's words, a derived objective, or the regions around the errors.

    Returns ``(query, query_as_given, derived_terms, anchor_lines, chosen_probe)``. ``chosen_probe`` is the result of a
    side-effect-free trial run when the error-anchored objective had to be compared with the plain one (the caller may reuse
    it); otherwise None."""
    # v1.4.0 (E6): a reply made only of conversational filler ("continue",
    # "thanks", "go ahead", "fix it", "OK") is an EMPTY query on every path.
    # The receipt/cache wrapper still show the caller's words.
    query_as_given = query
    if _is_filler_query(query):
        query = ""
    # TPC-style derived objective (opt-in): an empty/generic query normally
    # fails open. With derive_query=True the engine first tries to infer a
    # conservative task descriptor from the document's own recurring rare
    # terms; when no stable term structure exists the original empty query
    # stands and the usual fail-open applies. Receipts mark derived
    # objectives via query_source/derived_terms and the risk floor is
    # medium — an inferred intent never earns a "low" rating.
    derived_terms: list[str] = []
    if (
        derive_query
        and not query_has_distinctive_selectors(query or "")
        and not _topic_terms(query or "")
    ):
        derived_terms = _derive_query_terms(caller_text)
        if derived_terms:
            query = " ".join(derived_terms)
    # v1.6.0 (multilang): error-anchored objective (opt-in). With no usable query, tool output that carries
    # errors/diagnostics is compressed around them: the error region of each fingerprint's first exemplar
    # (head line plus adjacent frame lines, up to _ANCHOR_MAX_LINES regions) becomes the query. Receipts mark it
    # query_source="error-anchored"; the risk floor is medium, like a derived objective.
    # A generic query with no informative topic word (absent, or on >80% of lines) also gets the error regions,
    # appended after the caller's words when a side-effect-free probe shows that keeps every error fingerprint in less text.
    anchor_lines: list[str] = []
    chosen_probe = None
    if (
        anchor_errors
        and not derived_terms
        and not query_has_distinctive_selectors(query or "")
    ):
        topic = _topic_terms(query or "")
        if topic:
            # A generic query whose topic words are absent from the text or on
            # nearly every line carries no signal: anchor on the errors too,
            # keeping the caller's words in front.
            originals = [ln for ln in caller_text.split("\n", 4000)[:4000] if ln.strip()]
            sample = [ln.casefold() for ln in originals]
            tests = [_term_test(t.casefold()) for t in topic]
            uninformative = bool(sample) and all(
                (hits := sum(1 for ln in sample if test(ln))) == 0 or hits > 0.8 * len(sample)
                for test in tests
            )
            # A small erroring log is worth the same side-effect-free anchored
            # probe as an uninformative query; large logs never pay the second pass.
            small_erroring_log = (
                not uninformative
                and len(caller_text) <= _ANCHOR_RETRY_MAX_CHARS
                and bool(error_fingerprints(caller_text))
            )
            rare_topic_lines = []
            if (
                not uninformative
                and not small_erroring_log
                and len(sample) >= 20
                and len(caller_text) <= _ANCHOR_RETRY_MAX_CHARS
                and route_content_type(caller_text.split("\n", 50)[:50]) == "log"
            ):
                rare_hits = []
                seen_rare_lines = set()
                rare_hit_limit = max(2, len(sample) // 50)
                for test in tests:
                    hit_idx = [k for k, ln in enumerate(sample) if test(ln)]
                    if 1 <= len(hit_idx) <= rare_hit_limit:
                        for k in hit_idx:
                            line = originals[k]
                            if line not in seen_rare_lines and not _is_trust_risk_line(line):
                                seen_rare_lines.add(line)
                                rare_hits.append(line)
                if rare_hits and len(rare_hits) <= _ANCHOR_MAX_LINES:
                    rare_topic_lines = rare_hits
            if uninformative or small_erroring_log or rare_topic_lines:
                anchor_lines = _anchor_regions(caller_text, _ANCHOR_MAX_LINES)
                if not anchor_lines and rare_topic_lines:
                    anchor_lines = [
                        _strip_anchor_prefix(line.strip())[:_ANCHOR_LINE_CHARS]
                        for line in rare_topic_lines
                    ]
                if anchor_lines:
                    anchored_query = (query or "") + "\n" + "\n".join(anchor_lines)
                    if len(caller_text) > _ANCHOR_RETRY_MAX_CHARS:
                        return anchored_query, query_as_given, derived_terms, anchor_lines, None
                    # Probe both objectives side-effect free (no CCR archive, log or
                    # decision cache); keep the anchored one only when it compresses successfully,
                    # retains every error fingerprint and is smaller than the plain one.
                    probe_ccr = bool(ccr) and (strategy or "extract").strip().lower() == "extract"
                    probe = dict(
                        mode=mode, budget_ratio=budget_ratio, ccr=probe_ccr, cache_prefix=False,
                        citations=citations, ccr_dir=ccr_dir, decision_cache=None, strategy="extract",
                        ambiguity_fail_open=ambiguity_fail_open, reorder_best=reorder_best,
                        semantic_tier=semantic_tier, log_dir=None, pin_patterns=pin_patterns,
                        pin_recent=pin_recent, min_savings_ratio=min_savings_ratio,
                        degraded_view=degraded_view, summary_endpoint=None, limits=limits,
                        derive_query=False, anchor_errors=False, gap_marker=gap_marker,
                        recursion_markers=recursion_markers, artifact_markers=artifact_markers,
                        content_hint=content_hint,
                        inline_short_gaps=inline_short_gaps, prose_brief=prose_brief,
                        _ccr_defer=True,
                    )
                    want = set(error_fingerprints(caller_text))

                    def _probe_ok(res: CompressResult) -> bool:
                        return not res.fail_open and want <= set(error_fingerprints(res.compressed_text))

                    def _keeps_error_context(anchored: CompressResult, plain: CompressResult) -> bool:
                        def _output_lines(text: Any) -> Any:
                            lines = set()
                            for raw in text.splitlines():
                                line = raw.strip()
                                if not line:
                                    continue
                                if line.startswith("[×") or line.startswith("[last]"):
                                    continue
                                lines.add(line)
                            return lines

                        plain_lines = _output_lines(plain.compressed_text)
                        anchored_lines = _output_lines(anchored.compressed_text)
                        original_lines = caller_text.splitlines()
                        template_counts = None
                        error_flags = [_is_error_line(line.strip()) for line in original_lines]
                        total = len(original_lines)
                        for index, raw in enumerate(original_lines):
                            line = raw.strip()
                            if not line:
                                continue
                            if not any(error_flags[max(0, index - 2):min(total, index + 3)]):
                                continue
                            if line in plain_lines and line not in anchored_lines:
                                if template_counts is None:
                                    template_counts = collections.Counter(
                                        mask_template(original.strip().lower()) for original in original_lines
                                    )
                                if template_counts.get(mask_template(line.lower()), 0) >= 3:
                                    continue
                                return False
                        return True

                    anchored_probe = compress_context(caller_text, anchored_query, **probe)
                    if _probe_ok(anchored_probe):
                        plain_probe = compress_context(caller_text, query or "", **probe)
                        if (
                            not _probe_ok(plain_probe)
                            or (
                                len(anchored_probe.compressed_text) < len(plain_probe.compressed_text)
                                and _keeps_error_context(anchored_probe, plain_probe)
                            )
                        ):
                            query = anchored_query
                            chosen_probe = anchored_probe
                        else:
                            anchor_lines = []
                            chosen_probe = plain_probe
                    else:
                        anchor_lines = []
        else:
            anchor_lines = _anchor_regions(caller_text, _ANCHOR_MAX_LINES)
            if anchor_lines:
                query = "\n".join(anchor_lines)
    return query, query_as_given, derived_terms, anchor_lines, chosen_probe


def _normalise_options(
    *,
    min_savings_ratio: Any,
    mode: Any,
    pin_recent: Any) -> Any:
    """Check and normalise the mode and the savings threshold. Raises ValueError for a mode or ratio the engine does not know.

    Returns ``(requested_mode, mode_norm, pin_recent, min_savings_ratio)``."""
    requested_mode = (mode or "adaptive").strip().lower()
    if requested_mode not in {"adaptive", "fixed", "compiler", "precision"}:
        raise ValueError(
            f"unknown mode {mode!r} (expected adaptive/fixed/compiler/precision)"
        )
    mode_norm = (
        "adaptive" if requested_mode in {"compiler", "precision"} else requested_mode
    )
    try:
        pin_recent_num = float(pin_recent or 0)
        huge_int = False
    except OverflowError:
        # An int too large to represent as a float is still a valid count —
        # the pre-float conversion accepted it.
        huge_int = True
    except (TypeError, ValueError):
        pin_recent_num = math.nan
        huge_int = False
    if huge_int:
        pin_recent = max(0, int(pin_recent))
    elif not math.isfinite(pin_recent_num):
        raise ValueError(
            f"pin_recent must be a finite non-negative integer, got {pin_recent!r}"
        )
    else:
        pin_recent = max(0, int(pin_recent_num))
    if min_savings_ratio is None:
        min_savings_ratio = 0.10
    if isinstance(min_savings_ratio, bool) or not isinstance(min_savings_ratio, (int, float)):
        raise TypeError(f"min_savings_ratio must be a number, got {type(min_savings_ratio).__name__}")
    min_savings_ratio = float(min_savings_ratio)
    if not 0.0 <= min_savings_ratio < 1.0:
        raise ValueError(
            f"min_savings_ratio must be in [0, 1), got {min_savings_ratio!r}"
        )
    return requested_mode, mode_norm, pin_recent, min_savings_ratio


def _collect_reasons(
    *,
    adapter_info: Any,
    ccr: Any,
    degraded: Any,
    fail_open: Any,
    freeze_cache_saturated: Any,
    industrial: Any,
    kept: Any,
    log_error_retention: Any,
    risk: Any,
    savings_gate: Any,
    scored: Any,
    secret_in_input: Any,
    source_pin_loss: Any,
    structural_collapse_only: Any) -> Any:
    """Human-readable reasons for the result, and the risk after the degraded-view adjustment. Returns ``(reasons, risk)``."""
    reasons = sorted({scored[i]["reason"] for i in kept if i < len(scored)})
    # A kept exemplar-flagged block means the exemplar mechanism contributed to
    # retention even when the block's primary reason was something else (for
    # example a query-term hit) — the relabel at score time only covers
    # context/log-error/critical-lines reasons.
    if any(scored[i].get("error_exemplar") for i in kept if i < len(scored)):
        reasons.append("error exemplar")
    if source_pin_loss:
        reasons.append("original pinned blocks could not be preserved")
    if industrial.applied:
        reasons.append(f"industrial adapter: {industrial.profile.format}")
    if adapter_info is not None and not fail_open:
        reasons.append(f"format adapter: {adapter_info['name']}")
    if freeze_cache_saturated:
        reasons.append("freeze cache capacity reached")
    if savings_gate:
        reasons.append("savings below min_savings_ratio")
    if structural_collapse_only and not fail_open:
        reasons.append("structural collapse only (query terms absent)")
    if log_error_retention and log_error_retention["kept"] < log_error_retention["total"]:
        reasons.append(
            f"log error fingerprints lost: {log_error_retention['kept']}"
            f"/{log_error_retention['total']} kept"
        )
    if degraded:
        reasons.append("degraded scoring view")
        if risk == "low":
            risk = "medium"
    if ccr and secret_in_input:
        # dsh-jev-pre-compaction lesson: scan for secrets BEFORE archiving.
        reasons.append("ccr skipped: secret material detected")
    return reasons, risk


def _objective_is_empty_or_absent(query: str, original_text: str) -> bool:
    """The guards of :func:`_apply_query_guards`, read before scoring: an empty or filler query, or one whose
    distinctive terms occur nowhere in the text."""
    q = query or ""
    if not q.strip():
        return True
    if not query_has_distinctive_selectors(q) and not _topic_terms(q):
        return True
    terms = [t for t in distinctive_query_terms(q) if not t.startswith("script:")]
    if terms:
        blob = original_text.casefold() if original_text.isascii() else _match_fold(original_text)
        return not any(t in blob for t in terms)
    return query_profile(q, original_text).basis == "cross_lingual"


def _structural_exit_lines(
    *,
    adapter_info: Any,
    ambiguity_fail_open: Any,
    code_hint: Any,
    content_type: Any,
    decision_cache: Any,
    degraded: Any,
    lines: Any,
    min_savings_ratio: Any,
    mode_norm: Any,
    no_table: Any,
    original_text: Any,
    prose_brief: Any,
    query: Any,
    route_hint: Any,
    text: Any) -> Any:
    """The structural fold to return when scoring may be skipped, else None. Only for an empty, filler or absent
    objective, never for adapter output, source code, a prose brief, a CSV, a frozen decision cache, a
    non-adaptive mode or text carrying injection-shaped (trust-risk) lines, and only when the fold clears
    ``min_savings_ratio`` (otherwise the normal path runs and fails open exactly as before)."""
    if (
        _PINNED_LINES.get() or adapter_info is not None or ambiguity_fail_open or degraded or mode_norm != "adaptive"
        or decision_cache is not None or code_hint or route_hint == "numbered_code"
        or content_type not in ("log", "text")
    ):
        return None
    q = query or ""
    if prose_brief and not q.strip() and content_type == "text":
        return None
    if not _objective_is_empty_or_absent(q, original_text):
        return None
    if not query_has_distinctive_selectors(q) and not no_table and _looks_like_csv(original_text):
        return None
    folded = "\n".join(lines)
    if folded == original_text:
        return None
    if _TRUST_RISK_RE.search(_normalise_instruction_text(folded)) is not None:
        return None
    original_tokens = estimate_tokens(original_text)
    kept_tokens = estimate_tokens(folded)
    if original_tokens > 200:
        clears = 1.0 - kept_tokens / max(1, original_tokens) >= min_savings_ratio
    else:
        clears = kept_tokens < original_tokens
    return lines if clears else None


def _builtin_anchor_lines(
    *,
    adapter_info: Any,
    anchor_lines: Any,
    code_hint: Any,
    content_type: Any,
    degraded: Any,
    derived_terms: Any,
    mode_norm: Any,
    query: Any,
    route_hint: Any,
    text: Any) -> Any:
    """Error regions as the built-in objective of a generic or absent query on a log (existing error fingerprints,
    trust-risk lines excluded, no probe run). Empty when the caller already chose an objective or no real error exists."""
    if (
        _PINNED_LINES.get() or adapter_info is not None or anchor_lines or derived_terms or code_hint or degraded
        or mode_norm != "adaptive" or content_type != "log" or route_hint == "numbered_code"
    ):
        return []
    if not _objective_is_empty_or_absent(query, text):
        return []
    if "[\u00d7" in text or "frames omitted" in text or "[\u2026" in text or "[last] " in text:
        return []  # already folded or cut by the engine: anchoring again would not be idempotent
    if not any(not _is_trust_risk_line(example) for example in error_fingerprints(text).values()):
        return []
    return _anchor_regions(text, _ANCHOR_MAX_LINES)


def _score_select_render(
    *,
    adapter_info: Any,
    ambiguity_fail_open: Any,
    blocks: Any,
    budget_ratio: Any,
    caller_text: Any,
    citations: Any,
    code_hint: Any,
    content_type: Any,
    decision_cache: Any,
    degraded: Any,
    gap_marker: Any,
    lines: Any,
    mode_norm: Any,
    no_table: Any,
    original_text: Any,
    pin_patterns: Any,
    pin_recent: Any,
    prose_brief: Any,
    query: Any,
    recall_base: Any,
    reorder_best: Any,
    score_lines: Any,
    semantic_tier: Any,
    text: Any) -> Any:
    """Score the blocks, apply pins and frozen decisions, select, reconcile, apply the query guards and render. Returns ``(scored, decision_cache, kept, fail_open, risk, selection, compressed, recall, structural_collapse_only)``."""
    scored = _score_with_degraded_view(
        blocks=blocks,
        content_type=content_type,
        degraded=degraded,
        query=query,
        score_lines=score_lines,
    )

    pin_recent_ids = _apply_pins(
        pin_patterns=pin_patterns,
        pin_recent=pin_recent,
        scored=scored,
    )

    # Freeze-on-first-sight: if a decision_cache is provided and the block
    # fingerprints match prior turns, replay the stored keep/drop decisions
    # byte-identically. This keeps the provider prompt cache warm across a
    # multi-turn session (the prefix doesn't churn when new turns arrive).
    if decision_cache is not None and not isinstance(decision_cache, dict):
        decision_cache = None
    if decision_cache is not None:
        scored = _apply_freeze(decision_cache, scored, text, query or "")
    _reorder = bool(reorder_best) and adapter_info is None
    kept, fail_open, risk, selection = _select_blocks(
        budget_ratio=budget_ratio, caller_text=caller_text, citations=citations,
        code_hint=code_hint, content_type=content_type, gap_marker=gap_marker, lines=lines,
        mode_norm=mode_norm, prose_brief=prose_brief, query=query, score_lines=score_lines,
        scored=scored, semantic_tier=semantic_tier,
    )
    kept, fail_open, risk = _reconcile_selection(
        adapter_info=adapter_info, ambiguity_fail_open=ambiguity_fail_open, code_hint=code_hint,
        decision_cache=decision_cache, fail_open=fail_open, kept=kept,
        pin_recent_ids=pin_recent_ids, query=query, risk=risk, scored=scored,
    )

    fail_open, risk = _apply_query_guards(
        adapter_info=adapter_info,
        fail_open=fail_open,
        no_table=no_table,
        original_text=original_text,
        query=query,
        risk=risk,
        selection=selection,
    )

    render_source_indices: list[int | None] | None = (
        [] if _uses_mixed_newlines(caller_text) else None
    )
    compressed, kept, fail_open, risk, recall, structural_collapse_only = _render_and_check_recall(
        adapter_info=adapter_info, ambiguity_fail_open=ambiguity_fail_open, caller_text=caller_text,
        citations=citations, decision_cache=decision_cache, fail_open=fail_open,
        gap_marker=gap_marker, kept=kept, lines=lines, original_text=original_text, query=query,
        recall_base=recall_base, _reorder=_reorder, risk=risk, score_lines=score_lines,
        scored=scored, source_indices_out=render_source_indices,
    )
    return (
        scored, decision_cache, kept, fail_open, risk, selection, compressed,
        recall, structural_collapse_only, render_source_indices,
    )


def _apply_cost_gates(
    *,
    adapter_info: Any,
    caller_text: Any,
    compressed: Any,
    fail_open: Any,
    kept: Any,
    min_savings_ratio: Any,
    original_text: Any,
    recall: Any,
    risk: Any,
    savings_gate: Any,
    scored: Any,
    source_pin_texts: Any,
    tool_payload: Any=None,
    tool_meta_line: Any="",
    tool_inner_text: Any="",
    tool_envelope_source: Any=None,
    body_empty: Any=False) -> Any:
    """Token counts and the fail-open gates on the result: net-negative size, too little savings, and lost pinned source text. Returns ``(original_tokens, kept_tokens, trust_filtered, compressed, kept, fail_open, risk, savings_gate, source_pin_loss, recall, screened_preserved)``."""
    # An empty extract is the worst possible outcome: the agent is handed
    # nothing while the receipt claims 100% saved and no fail-open. It is
    # reachable whenever every scored block carries the trust flag — one
    # injection-shaped paragraph in a two-line answer, or a document whose
    # lines all mention "ignore the system clock". A caller can only recover
    # from a fail-open, so an empty render fails open like any other doubt.
    trust_filtered = any(
        b.get("trust_risk") and not b.get("pinned") and b["id"] not in kept
        for b in scored
    )
    if not fail_open and (body_empty or not compressed.strip()) and caller_text.strip():
        # The fallback may restore uncertainty, never a screening decision:
        # when the empty render is empty because instruction-shaped blocks
        # were filtered, returning the caller's bytes would put those blocks
        # back at the trust boundary's head. A screened empty result still
        # fails open — the verdict is what the host needs — but only ordinary
        # emptiness restores the original text.
        if not trust_filtered:
            compressed = caller_text
            kept = {b["id"] for b in scored}
        elif not compressed.strip():
            compressed = _FLAGGED_BLOCK_WITHHELD
        elif body_empty:
            compressed = compressed.rstrip("\n") + "\n" + _FLAGGED_BLOCK_WITHHELD
        fail_open = True
        risk = "high"
        recall = 0.0
    original_tokens = estimate_tokens(original_text)
    kept_tokens = estimate_tokens(compressed)
    screened_preserved = False

    if (
        not fail_open
        and adapter_info is not None
        and adapter_info.get("preserved")
        and not trust_filtered
    ):
        # The adapter preserved its payload verbatim: no rows were removed,
        # so unwrapping a tool envelope must not pass as savings — the
        # char-count drop is JSON unescaping, not compaction. Return the
        # caller's original bytes unless a safety policy already forced a
        # change; when envelope metadata does need screening, only the
        # unsafe values are transformed inside the original
        # object — shape, unrelated scalar and nested metadata survive and
        # the payload is re-emitted as the sanitized body.
        if tool_payload is not None and tool_payload.wrapped:
            compressed = _preserved_tool_envelope(
                tool_envelope_source,
                caller_text,
                tool_payload.field,
                tool_inner_text,
                tool_meta_line + tool_inner_text,
            )
            screened_preserved = compressed != caller_text
        else:
            compressed = caller_text
        kept = {b["id"] for b in scored}
        fail_open = True
        risk = "high"
        kept_tokens = estimate_tokens(compressed)
    # Cost gate: if the compressed output is LARGER than the original
    # (net-negative savings), fail open. This happens when citations and
    # the CCR marker add more tokens than the dropped blocks saved.
    #
    # Provider cache pricing makes this more nuanced: Anthropic charges
    # 1.25× for cache writes and 0.1× for cache reads. If the context is
    # already cached (repeated session), the original is cheap to re-send
    # and the compression overhead may not be worth it. We model this
    # with a simple heuristic: if the savings are < 10%, the overhead of
    # citations + CCR marker likely exceeds the cache-read savings.
    elif (
        not fail_open
        and (
            kept_tokens > original_tokens
            or (kept_tokens >= original_tokens and len(compressed) > len(original_text))
        )
        and not trust_filtered
    ):
        compressed = original_text
        kept = {b["id"] for b in scored}
        fail_open = True
        risk = "high"
        kept_tokens = estimate_tokens(compressed)
    elif not fail_open and original_tokens > 200:
        # For substantial contexts, check if the savings justify the
        # compression overhead. If we're saving less than 10%, the
        # citation/CCR overhead likely exceeds the benefit, especially
        # when the provider cache makes the original cheap to re-send.
        if adapter_info is not None:
            # Estimator undercounts identifier-like dropped lines, so use char savings as a floor.
            token_savings = 1.0 - kept_tokens / max(1, original_tokens)
            char_savings = 1.0 - len(compressed) / max(1, len(original_text))
            savings_ratio = max(token_savings, char_savings)
        else:
            savings_ratio = 1.0 - (kept_tokens / max(1, original_tokens))
        if savings_ratio < min_savings_ratio and not trust_filtered:
            compressed = original_text
            kept = {b["id"] for b in scored}
            fail_open = True
            risk = "high"
            savings_gate = True
            kept_tokens = estimate_tokens(compressed)

    pin_occurrences = collections.Counter(source_pin_texts)
    source_pin_loss = not fail_open and any(
        _count_pin_block_occurrences(compressed, part) < occurrences
        for part, occurrences in pin_occurrences.items()
    )
    if source_pin_loss:
        if trust_filtered:
            # Pin recovery and trust screening cannot both be satisfied from
            # the caller's bytes. A partial extract would present missing
            # pinned records as an actionable answer, so the safe failure is
            # explicit and contains no unpinned remainder.
            compressed = _FLAGGED_BLOCK_WITHHELD
        else:
            compressed = caller_text
            kept = {block['id'] for block in scored}
        fail_open = True
        risk = 'high'
        recall = 0.0
        kept_tokens = estimate_tokens(compressed)

    if (
        fail_open
        and compressed != caller_text
        and not trust_filtered
        and not screened_preserved
    ):
        compressed = caller_text
        kept_tokens = estimate_tokens(compressed)
    return original_tokens, kept_tokens, trust_filtered, compressed, kept, fail_open, risk, savings_gate, source_pin_loss, recall, screened_preserved


def _render_and_check_recall(
    *,
    adapter_info: Any,
    ambiguity_fail_open: Any,
    caller_text: Any,
    citations: Any,
    decision_cache: Any,
    fail_open: Any,
    gap_marker: Any,
    kept: Any,
    lines: Any,
    original_text: Any,
    query: Any,
    recall_base: Any,
    _reorder: Any,
    risk: Any,
    score_lines: Any,
    scored: Any,
    source_indices_out: Any = None) -> Any:
    """Render the kept blocks (or restore the original when failing open), then widen the selection once if query entities were lost. Returns ``(compressed, kept, fail_open, risk, recall, structural_collapse_only)``."""
    collapsed = "\n".join(lines)
    structural_collapse_only = False
    render_source_indices: list[int | None] | None = [] if source_indices_out is not None else None
    rendered_from_selection = False

    def render_selection() -> str:
        nonlocal rendered_from_selection
        out = _render(
            lines, scored, kept, citations=citations, reorder_best=_reorder,
            gap_marker=gap_marker, total_chars=len(caller_text),
            content_lines=score_lines, query=query,
            source_indices=render_source_indices,
        )
        rendered_from_selection = True
        return out

    if fail_open:
        annotated_ids = {
            b["id"] for b in scored if b.get("trust_risk") and not b.get("pinned")
        }
        if annotated_ids:
            # Restore ordinary data when uncertain, but never undo a block
            # annotation. Explicitly pinned blocks remain eligible.
            kept = {b["id"] for b in scored if b["id"] not in annotated_ids}
            compressed = render_selection()
            fail_open = False
            risk = "high"
        # Do not undo a useful structured collapse (repeated INFO lines).
        # Baseline RAG wins on JP/KO heartbeats by keeping the error and
        # dropping repeats; restoring original bytes here threw that away.
        elif (
            not ambiguity_fail_open
            and collapsed != original_text
            and len(collapsed) < 0.7 * max(1, len(original_text))
        ):
            fail_open = False
            compressed = collapsed
            rendered_from_selection = False
            kept = {b["id"] for b in scored}
            # v1.4.0 (E7): the query never selected anything here; what is
            # returned is the structural collapse alone (repeat folding,
            # frame runs), not an answer-driven extract. Say so.
            structural_collapse_only = True
        else:
            compressed = original_text
            kept = {b["id"] for b in scored}
    else:
        compressed = render_selection()

    if (adapter_info is not None and not fail_open
            and all(block["id"] in kept for block in scored)):
        # Selection is already final: preserve whitespace inside complete records,
        # including blank diff context lines, instead of manufacturing new gaps.
        compressed = collapsed
    recall = _entity_recall(recall_base, compressed, query or "")
    if recall < 0.66 and not fail_open:
        # One expansion pass: add any dropped block that still holds a query key.
        keys = _extract_entities(query or "") + _extract_terms(query or "")
        for b in scored:
            if b["id"] in kept or b.get("trust_risk") or b.get("sequence_unframed"):
                continue
            if any(_soft_has(b["text"], k) for k in keys):
                kept.add(b["id"])
        if decision_cache is not None:
            kept = _enforce_frozen_decisions(scored, kept)
        compressed = render_selection()
        recall = _entity_recall(recall_base, compressed, query or "")
        trust_risks = {
            b["id"]
            for b in scored
            if b.get("trust_risk") and not b.get("pinned")
        }
        if trust_risks:
            # Filter the CURRENT selection down by trust risks — do not
            # rebuild it as "everything except risks". Rebuilding discards
            # the selector's careful small keep-set and re-inflates the
            # payload to near-original size (v0.5.19 production QA finding).
            kept = {bid for bid in kept if bid not in trust_risks}
            if decision_cache is not None:
                kept = _enforce_frozen_decisions(scored, kept)
            compressed = render_selection()
            risk = "high"
        elif recall < 0.5:
            compressed = original_text
            rendered_from_selection = False
            fail_open = True
            risk = "high"
            kept = {b["id"] for b in scored}
    if source_indices_out is not None:
        source_indices_out.clear()
        if rendered_from_selection and render_source_indices is not None:
            source_indices_out.extend(render_source_indices)
    return compressed, kept, fail_open, risk, recall, structural_collapse_only


def _apply_query_guards(
    *,
    adapter_info: Any,
    fail_open: Any,
    no_table: Any,
    original_text: Any,
    query: Any,
    risk: Any,
    selection: Any) -> Any:
    """Fail open when the query is empty or filler, names nothing present in the text, or the text is a CSV without a selector. Returns ``(fail_open, risk)``."""
    q = query or ""
    prose_brief_used = selection.get("path") == "prose-brief" and not fail_open
    # Structural test-runner output is query-independent; skip the empty/filler guard.
    test_output_adapter = adapter_info is not None and adapter_info.get("name") == "test_output"
    if not prose_brief_used and not test_output_adapter and (
        not q.strip()
        or (not query_has_distinctive_selectors(q) and not _topic_terms(q))
    ):
        fail_open = True
        risk = "high"
    else:
        latin_terms = [
            t
            for t in distinctive_query_terms(q)
            if not t.startswith("script:")
        ]
        if latin_terms:
            blob = original_text.casefold() if original_text.isascii() else _match_fold(original_text)
            if not any(t in blob for t in latin_terms):
                fail_open = True
                risk = "high"
        elif query_profile(q, original_text).basis == "cross_lingual":
            # 1.10.0: a query that names only non-Latin units (a Chinese question about an English log) and
            # none of them is in the text says nothing about this text: the same fail-open as an absent Latin term.
            fail_open = True
            risk = "high"
    if (
        not query_has_distinctive_selectors(q)
        and not no_table
        and _looks_like_csv(original_text)
    ):
        fail_open = True
        risk = "high"
    return fail_open, risk


def _reconcile_selection(
    *,
    adapter_info: Any,
    ambiguity_fail_open: Any,
    code_hint: Any,
    decision_cache: Any,
    fail_open: Any,
    kept: Any,
    pin_recent_ids: Any,
    query: Any,
    risk: Any,
    scored: Any) -> Any:
    """Re-apply frozen decisions, supersession, error exemplars and pins to the keep-set, let a format adapter keep everything, and honour ambiguity_fail_open. Returns ``(kept, fail_open, risk)``."""
    if not fail_open:
        if decision_cache is not None:
            kept = _enforce_frozen_decisions(scored, kept)
        # Temporal supersession: a later kept block that explicitly marks an
        # earlier kept block stale (now/obsolete/override/newer date) prunes
        # it after cache replay, so a frozen keep cannot revive stale data.
        # v1.4.0: not for content the caller says is source code. The markers
        # are prose ("override", "deprecated", " disabled" are ordinary code
        # words) and two functions share identifiers by construction, so a
        # comment in a LATER function would evict the very function asked
        # about — and the hint exists so function bodies survive.
        if not code_hint:
            recall_candidate_ids = set()
            recall_keys = _extract_entities(query or "") + _extract_terms(query or "")
            if recall_keys:
                recall_candidate_ids = {
                    b["id"]
                    for b in scored
                    if b["id"] not in kept
                    and not b.get("trust_risk")
                    and any(_soft_has(b["text"], key) for key in recall_keys)
                }
            kept = apply_supersession(scored, kept, provenance_ids=recall_candidate_ids)
        # v1.4.0 (E3) safety net: neither a frozen drop nor supersession may
        # evict the one exemplar block of a level-tagged log error.
        kept |= {
            b["id"]
            for b in scored
            if b.get("error_exemplar") and not b.get("trust_risk")
        }
        if pin_recent_ids:
            # Pins are never touched: a score-999 boost alone cannot reach
            # kept when a selector path ignores raw scores (needle-only),
            # and neither freeze nor supersession may evict a pin.
            kept |= pin_recent_ids
    if adapter_info is not None and scored and not ambiguity_fail_open:
        # v1.4.0 (E5): the format adapter already chose what to keep (every
        # header, whole hunks, grouped matches); block scoring must not drop a
        # file header or half a hunk. Risk reflects how the adapter chose.
        kept = {b["id"] for b in scored}
        fail_open = False
        risk = "low" if query_has_distinctive_selectors(query or "") else "medium"
    if ambiguity_fail_open:
        fail_open = True
        risk = "high"
    return kept, fail_open, risk


def _block_limit_fail_open_result(
    *,
    blocks: Any,
    budget_ratio: Any,
    caller_text: Any,
    citations: Any,
    content_hint: Any,
    industrial: Any,
    query_as_given: Any,
    requested_mode: Any,
    strategy: Any) -> Any:
    """The fail-open result for input with more blocks than the limit allows."""
    tokens = estimate_tokens(caller_text)
    reason = (
        f"block limit exceeded: {len(blocks)} > "
        f"{industrial.limits.max_blocks}"
    )
    receipt = {
        "schema_version": "1",
        "engine": "tameru",
        "policy": "local-fail-open",
        "query_hash": hashlib.sha256(
            (query_as_given or "").encode("utf-8", errors="surrogatepass")
        ).hexdigest()[:12],
        "savings_pct": 0.0,
        "risk": "high",
        "content_hint": content_hint,
        "industrial": industrial.to_dict(),
    }
    receipt.update(
        _receipt_hashes(
            caller_text,
            caller_text,
            industrial,
            mode=requested_mode,
            strategy=strategy,
            budget_ratio=budget_ratio,
            citations=citations,
        )
    )
    return CompressResult(
        compressed_text=caller_text,
        original_tokens=tokens,
        kept_tokens=tokens,
        tokens_saved_pct=0.0,
        policy_name="local-fail-open",
        mode=requested_mode,
        keep_ratio=1.0,
        tokens_saved=0,
        kept_line_ratio=1.0,
        compression_risk="high",
        confidence=0.0,
        content_type=industrial.profile.format,
        fail_open=True,
        reasons=[reason],
        receipt=receipt,
    )


def _split_into_lines(
    *,
    adapter_info: Any,
    code_hint: Any,
    industrial: Any,
    prose_brief: Any,
    query: Any,
    route_hint: Any,
    text: Any) -> Any:
    """Split the working text into lines and decide the content type; ``recall_base`` is the text recall is measured against. Returns ``(lines, content_type, recall_base)``."""
    if adapter_info is not None:
        # Adapters already choose complete records. Do not crush/fold inside them.
        lines = text.split("\n")
        content_type = _HINT_ROUTES.get(route_hint) or route_content_type(lines)
        recall_base = text
    elif query_has_distinctive_selectors(query or ""):
        lines, content_type = preprocess(text, query or "", content_hint=route_hint)
        if industrial.applied:
            content_type = industrial.profile.format
        # Recall must be measured against the text the selector actually saw.
        recall_base = "\n".join(lines) if content_type == "log" else text
    else:
        # Do not fingerprint-collapse logs or crush JSON on a generic query.
        # (Perf, v1.4.0: preprocess() output was computed and then discarded
        # on this path — ~0.4 s of log collapsing per 650 KB — so it is not
        # run at all; the result is identical.)
        lines = _compact_progress_lines(text.split("\n"))
        content_type = _HINT_ROUTES.get(route_hint) or route_content_type(lines)
        recall_base = text
        if content_type == "log" and not _PINNED_LINES.get():
            # (pins active: the caller's pinned blocks are located in the ORIGINAL line structure, so nothing is folded)
            # 1.10.0: the STRUCTURAL pass (progress removal, [×N] template collapse, per-cause frame folding)
            # runs for every log/trace route whatever the query; only query-driven selection is skipped.
            folded = structural_log_pass(lines)
            if folded != lines:
                lines = folded
                recall_base = "\n".join(lines)
        if content_type == "json":
            summarized = preprocess_json(text, query or "")
            if summarized != text:
                lines = _compact_progress_lines(summarized.split("\n"))
        elif content_type == "text":
            lines = _fold_repeated_sentences(lines)
            # 1.10.0: compile / resolve / download / passing-test noise in text-routed tool output is
            # folded the same way a log route folds it (counts, never the failures).
            folded = _fold_build_noise(lines) if not _PINNED_LINES.get() else lines
            if folded != lines:
                lines = folded
                recall_base = "\n".join(lines)
            # Split long multi-sentence prose lines into sentence blocks so the
            # no-query prose brief can reach the minimum block count.
            if (
                prose_brief
                and not (query or "").strip()
                and not code_hint
                and len(_segment_blocks_memo(lines)) < _PROSE_MIN_BLOCKS
            ):
                split = _split_prose_sentences(lines)
                if (
                    split is not lines
                    and len(_segment_blocks_memo(split)) >= _PROSE_MIN_BLOCKS
                ):
                    lines = split
    return lines, content_type, recall_base


def _screen_json_instructions(value: Any) -> Any:
    """Replace instruction-shaped strings in place, so the trust screen keeps the document whole."""
    if isinstance(value, dict):
        return {
            key: _screen_json_instructions(item)
            for key, item in value.items()
            if not _is_trust_risk_line(json.dumps(key, ensure_ascii=False))
        }
    if isinstance(value, list):
        return [_screen_json_instructions(item) for item in value]
    if isinstance(value, str) and _is_trust_risk_line(json.dumps(value, ensure_ascii=False)):
        return f"[{len(value)} chars omitted]"
    return value


def _json_needs_trust_screen(text: str) -> bool:
    return any(_block_is_trust_risk(b["text"]) for b in _segment_blocks_memo(text.split("\n")))


def _select_json_document(
    text: str, query: str, *, route_hint: str | None
) -> tuple[str, dict[str, Any] | None]:
    """Crush a whole JSON document and claim the result as the final selection, because dropping
    lines from it would leave unparseable JSON. Returns ``(text, None)`` when nothing was crushed
    or when instruction-shaped text cannot be screened out of the result."""
    lines = _norm_newlines(text).split("\n")
    if (_HINT_ROUTES.get(route_hint or "") or route_content_type(lines)) != "json":
        return text, None
    if unwrap_tool_payload(text).inner != text:
        return text, None
    crushed = preprocess_json(text, query)
    if crushed == text or not _is_json_document(crushed):
        return text, None
    if _json_needs_trust_screen(crushed):
        screened = _screen_json_instructions(loads_for_rewrite(crushed))
        crushed = json.dumps(screened, ensure_ascii=False, indent=2)
        if _json_needs_trust_screen(crushed):
            return text, None
    return crushed, {
        "name": "json_document",
        "total_records": None,
        "kept_records": None,
        "reason": "matching JSON items selected; document structure preserved",
    }


def _preprocess_for_selectors(
    *,
    adapter_gap: Any,
    adapter_info: Any,
    code_hint: Any,
    no_table: Any,
    query: Any,
    text: Any) -> Any:
    """Crush embedded JSON, CSV rows and filler comments, but only when the query names something specific. Returns ``(text, adapter_info)``."""
    # Destructive preprocess (JSON crush / later log collapse) only when
    # the query names something specific. Generic/empty queries must not
    # delete array tails or fingerprint-collapse logs before scoring.
    if query_has_distinctive_selectors(query or "") and not code_hint and not adapter_info:
        # (content_hint code/numbered_code: source code with commas or JSON
        # literals is not a table to crush; function bodies must survive.)
        if route_content_type(_norm_newlines(text).split("\n")) != "json":
            before_json = text
            text = _preprocess_json(text, query or "")
            if text != before_json:
                adapter_info = {
                    "name": "embedded_json",
                    "total_records": None,
                    "kept_records": None,
                    "reason": "complete JSON payloads selected; envelope preserved",
                }
        if adapter_info is None:
            if not no_table:
                text = preprocess_csv(text, query or "", gap_marker=adapter_gap)
            text = preprocess_filler_comments(text, query or "")
    return text, adapter_info


def _select_format_adapter(
    *,
    adapter_gap: Any,
    caller_text: Any,
    content_hint: Any,
    industrial: Any,
    payload_industrial: Any,
    query: Any,
    route_hint: Any,
    text: Any) -> Any:
    """Let the diff, grep, test-runner, YAML-document and agent adapters claim the text. Returns ``(text, adapter_info)``; ``adapter_info`` is None when none did."""
    adapter_info: dict[str, Any] | None = None
    report_result = (payload_industrial.format_result if payload_industrial is not None
                     and payload_industrial.format_result is not None else industrial.format_result)
    if report_result is not None and report_result.format in REPORT_FORMATS:
        adapter_info = {
            "name": report_result.format, "total_records": report_result.total_records,
            "kept_records": report_result.kept_records,
            "reason": report_result.reason,
        }
    _pre_test_text = text
    if adapter_info is None:
        text = preprocess_test_runner(
            text, query or "", content_hint=content_hint, gap_marker=adapter_gap
        )
    if adapter_info is None and (
        text is not _pre_test_text
        and content_hint in (None, "test")
        and len(text) <= _TEST_REDUCTION_FINAL_CHARS
        and detect_test_runner(_pre_test_text) is not None
    ):
        # Same for a reduced test run (v1.4.0): block scoring must not drop
        # the failing test's name/file line that the reduction kept (jest
        # "FAIL f.test.js" / "● suite › case" vs "which tests failed?").
        # Larger reductions still go through scoring and its budget.
        adapter_info = {
            "name": "test_output",
            "total_records": None,
            "kept_records": None,
            "reason": "failure blocks and summaries kept",
        }
    if (
        adapter_info is None
        and industrial.profile.format == "yaml"
        and route_hint not in _CODE_HINTS
        and route_hint not in ("log", "json", "text")
        and any(line.rstrip() == "---" for line in caller_text.splitlines())
    ):
        # Whole YAML documents are the selection, including a declined/no-hit
        # selection: generic block scoring must not detach names from status.
        format_result = industrial.format_result
        adapter_info = {
            "name": "yaml_documents",
            "total_records": format_result.total_records if format_result else None,
            "kept_records": format_result.kept_records if format_result and format_result.applied else None,
            "reason": format_result.reason if format_result else "whole documents preserved",
        }
    if (
        adapter_info is None
        and route_hint not in _CODE_HINTS
        and route_hint not in ("log", "json", "text")
    ):
        text, adapter_info = apply_agent_adapters(
            text,
            query or "",
            hint=content_hint,
            gap_marker=adapter_gap,
            weak_query=not query_has_distinctive_selectors(query or ""),
            protected_lines=tuple(_ERR_PROTECTED.get()),
        )
    return text, adapter_info


def _summarise_result_or_none(
    *,
    budget_ratio: Any,
    caller_text: Any,
    ccr: Any,
    ccr_dir: Any,
    citations: Any,
    content_hint: Any,
    industrial: Any,
    original_text: Any,
    query: Any,
    query_as_given: Any,
    requested_mode: Any,
    secret_in_input: Any,
    source_pin_texts: Any,
    strategy: Any,
    summary_allow_remote: Any,
    summary_endpoint: Any,
    summary_models: Any,
    summary_timeout: Any,
    text: Any,
    tool_meta_line: Any) -> Any:
    """Summarise with the configured LLM. Returns the finished ``CompressResult`` when the summary is valid and shorter, else None so the caller falls back to extraction."""
    summary = _summarise_with_llm(
        text,
        query or "",
        endpoint=summary_endpoint,
        model_candidates=summary_models,
        timeout=summary_timeout,
        allow_remote=summary_allow_remote,
    )
    summary_valid = False
    summary_recall = 0.0
    if summary is not None:
        summary_valid, summary_recall = _summary_preserves_required_facts(
            text, summary, query or ""
        )
    if (
        summary is not None
        and summary_valid
        and estimate_tokens(summary) < estimate_tokens(text)
        and all(part in tool_meta_line + summary for part in source_pin_texts)
    ):
        # LLM summary is shorter than the original — use it.
        # Store the original in CCR for reversibility.
        ccr_info = None
        ccr_marker = ""
        if ccr:
            try:
                ccr_info = _ccr_store(caller_text, ccr_dir)
            except OSError:
                ccr_info = None
            if ccr_info is not None:
                ccr_marker = f"\n[CC-Retrieve: {ccr_info['hash']}]"
        result_text = tool_meta_line + summary + ccr_marker
        original_tokens = estimate_tokens(original_text)
        kept_tokens = estimate_tokens(result_text)
        keep_ratio = kept_tokens / max(1, original_tokens)
        summary_verifier = {
            "query_fact_recall": round(summary_recall, 3),
            "structured_ids_grounded": True,
            "risk": "medium",
            "score": round(summary_recall, 3),
        }
        summary_risk = "medium"
        return CompressResult(
            compressed_text=result_text,
            original_tokens=original_tokens,
            kept_tokens=kept_tokens,
            tokens_saved_pct=(1.0 - keep_ratio) * 100.0,
            policy_name="summarise-llm",
            mode=requested_mode,
            keep_ratio=keep_ratio,
            tokens_saved=original_tokens - kept_tokens,
            kept_line_ratio=1.0,
            cache_prefix_applied=False,
            compression_risk=(
                summary_risk if summary_risk in {"medium", "high"} else "medium"
            ),
            confidence=round(
                min(summary_recall, float(summary_verifier.get("score", 0.0))),  # type: ignore[arg-type]
                3,
            ),
            ccr=ccr_info,
            content_type="text",
            fail_open=False,
            frozen_blocks=0,
            reasons=(
                ["llm summary", "query facts verified"]
                + (["ccr skipped: secret material detected"] if ccr and secret_in_input else [])
            ),
            verifier=summary_verifier,
            receipt={
                "schema_version": "1",
                "engine": "tameru",
                "policy": "summarise-llm",
                "query_hash": hashlib.sha256(
                    (query_as_given or "").encode("utf-8", errors="surrogatepass")
                ).hexdigest()[:12],
                "savings_pct": round((1.0 - keep_ratio) * 100.0, 2),
                "risk": summary_risk,
                "content_hint": content_hint,
                "industrial": industrial.to_dict(),
                **_receipt_hashes(
                    caller_text,
                    result_text,
                    industrial,
                    mode=requested_mode,
                    strategy=strategy,
                    budget_ratio=budget_ratio,
                    citations=citations,
                ),
            },
        )
    return None


def _compress_auto_ladder(
    *,
    ambiguity_fail_open: Any,
    anchor_errors: Any,
    prose_brief: Any=False,
    inline_short_gaps: Any=False,
    budget_ratio: Any,
    cache_prefix: Any,
    caller_text: Any,
    ccr: Any,
    ccr_dir: Any,
    citations: Any,
    content_hint: Any,
    decision_cache: Any,
    degraded_view: Any,
    derive_query: Any,
    gap_marker: Any,
    limits: Any,
    log_dir: Any,
    min_savings_ratio: Any,
    pin_patterns: Any,
    pin_recent: Any,
    query_as_given: Any,
    recursion_markers: Any,
    artifact_markers: Any,
    reorder_best: Any,
    requested_mode: Any,
    semantic_tier: Any,
    summary_allow_remote: Any,
    summary_endpoint: Any,
    summary_models: Any,
    summary_timeout: Any) -> Any:
    """The 'auto' strategy: extract first, escalate to the LLM summariser only if extraction failed open."""
    # Progressive ladder (Claude Code tiers / JEV hook fallback):
    # run the cheap deterministic tier first, then escalate to the
    # LLM summariser only when extraction fails open (ambiguity,
    # saturated floors, min_savings undershoot). 'summarise' itself
    # falls back to 'extract' on any LLM failure, so the worst case
    # here is one extra deterministic pass.
    ladder_kwargs = dict(
        mode=requested_mode,
        budget_ratio=budget_ratio,
        ccr=ccr,
        cache_prefix=cache_prefix,
        citations=citations,
        ccr_dir=ccr_dir,
        decision_cache=decision_cache,
        ambiguity_fail_open=ambiguity_fail_open,
        reorder_best=reorder_best,
        semantic_tier=semantic_tier,
        log_dir=log_dir,
        pin_patterns=pin_patterns,
        pin_recent=pin_recent,
        min_savings_ratio=min_savings_ratio,
        degraded_view=degraded_view,
        limits=limits,
        derive_query=derive_query,
        anchor_errors=anchor_errors,
        gap_marker=gap_marker,
        recursion_markers=recursion_markers,
        artifact_markers=artifact_markers,
        content_hint=content_hint,
        prose_brief=prose_brief,
        inline_short_gaps=inline_short_gaps,
    )
    base = compress_context(caller_text, query_as_given, strategy="extract", **ladder_kwargs)
    if not base.fail_open:
        return base
    return compress_context(
        caller_text,
        query_as_given,
        strategy="summarise",
        summary_endpoint=summary_endpoint,
        summary_models=summary_models,
        summary_timeout=summary_timeout,
        summary_allow_remote=summary_allow_remote,
        **ladder_kwargs,
    )


def _preflight_fail_open_result(
    *,
    budget_ratio: Any,
    caller_text: Any,
    citations: Any,
    content_hint: Any,
    industrial: Any,
    query_as_given: Any,
    requested_mode: Any,
    strategy: Any) -> Any:
    """The fail-open result for input the industrial preflight refused."""
    tokens = estimate_tokens(caller_text)
    reason = industrial.reason or "industrial preflight failed open"
    fail_result = CompressResult(
        compressed_text=caller_text,
        original_tokens=tokens,
        kept_tokens=tokens,
        tokens_saved_pct=0.0,
        policy_name="local-fail-open",
        mode=requested_mode,
        keep_ratio=1.0,
        tokens_saved=0,
        kept_line_ratio=1.0,
        compression_risk="high",
        confidence=0.0,
        content_type=industrial.profile.format,
        fail_open=True,
        reasons=[reason],
        receipt={
            "schema_version": "1",
            "engine": "tameru",
            "policy": "local-fail-open",
            "query_hash": hashlib.sha256(
                (query_as_given or "").encode("utf-8", errors="surrogatepass")
            ).hexdigest()[:12],
            "savings_pct": 0.0,
            "risk": "high",
            "content_hint": content_hint,
            "industrial": industrial.to_dict(),
        },
    )
    assert fail_result.receipt is not None
    fail_result.receipt.update(
        _receipt_hashes(
            caller_text,
            caller_text,
            industrial,
            mode=requested_mode,
            strategy=strategy,
            budget_ratio=budget_ratio,
            citations=citations,
        )
    )
    return fail_result


def _industrial_preflight(
    *,
    adapter_gap: Any,
    analysis_text: Any=None,
    caller_text: Any,
    degraded: Any,
    degraded_view: Any,
    industrial_query: Any,
    limits: Any,
    no_table: Any,
    query: Any) -> Any:
    """Run the industrial preflight (size and safety limits, format adapters), degrading to a bounded scoring view when allowed, and preflight any wrapped tool payload. Returns ``(industrial, degraded, payload_industrial)``. ``analysis_text`` is the noise-free copy used for format detection when sparse artifact markers were stripped; hard limits still judge ``caller_text``."""
    # Neutralize the adapter INPUT, not its output: kept records are caller
    # content whose forged spans must not sail through, while the
    # ``[tameru:report …]`` banners and gap markers the adapter emits are
    # engine-produced — neutralizing the output would fullwidth them and a
    # re-compression would no longer recognize its own extract.
    # ANSI escapes can split a marker's literal span (a colored ``[…]``);
    # the later cleanup would reveal it inside rows that then skip the
    # final pass — match on the ANSI-stripped copy instead.
    vetted_source = analysis_text if analysis_text is not None else caller_text
    vetted = strip_ansi(vetted_source)
    industrial = industrial_preprocess(
        _neutralize_forged_markers(vetted),
        industrial_query, limits, gap_marker=adapter_gap,
        allow_reports=not no_table,
    )
    if (
        (
            (analysis_text is not None and analysis_text is not caller_text)
            or vetted != vetted_source
        )
        and not industrial.hard_fail_open
    ):
        # Hard limits judge the TRUE input: stripping marker lines can never
        # smuggle an oversized document past the character/line caps. Only
        # injected when the cleaned text passed on its own — a structural
        # refusal (YAML anchors, malformed records) must not be overwritten
        # by a size failure that a degraded view could then clear.
        true_profile = profile_input(caller_text, industrial.limits)
        if true_profile.limit_reason:
            industrial = replace(
                industrial, hard_fail_open=True,
                reason=true_profile.limit_reason,
                profile=true_profile, applied=False, text=caller_text,
            )
    degraded_profile = industrial.profile
    if (
        industrial.hard_fail_open
        and analysis_text is not None
        and analysis_text is not caller_text
        and industrial.profile.limit_reason.startswith(
            ("character limit", "line limit")
        )
    ):
        # The profile may describe the CLEANED text: a marker-stripped copy
        # is smaller, so the degraded ceiling must be judged on the true
        # input or oversized documents would compress after all.
        degraded_profile = profile_input(caller_text, industrial.limits)
    if (
        industrial.hard_fail_open
        and degraded_view
        and industrial.profile.limit_reason.startswith(
            ("character limit", "line limit")
        )
        and len(caller_text)
        <= industrial.limits.max_input_chars * _DEGRADED_OVERSIZE_FACTOR
        and degraded_profile.lines
        <= industrial.limits.max_lines * _DEGRADED_OVERSIZE_FACTOR
        and len(query or "") <= industrial.limits.max_query_chars
    ):
        # JEV-style degrade: keep size limits as a throughput guard, but let
        # the scorer see a bounded per-block view instead of refusing.
        # Safety gates preflight skipped (bidi controls, malformed
        # surrogates, oversize query) are re-verified here and stay hard.
        controls, overrides, malformed = unicode_safety_counts(caller_text)
        lim = industrial.limits
        if (
            not malformed
            and controls <= lim.max_bidi_controls
            and overrides <= lim.max_bidi_overrides
        ):
            industrial = replace(
                industrial,
                hard_fail_open=False,
                reason=f"degraded scoring view: {industrial.reason}",
            )
            degraded = True
    payload_industrial = None
    if not industrial.hard_fail_open:
        # The payload check unwraps the CLEANED text too: a standalone
        # marker line before a JSON envelope must not hide the envelope —
        # and the payload's own refusals (e.g. anchored YAML) still apply.
        candidate_payload = unwrap_tool_payload(
            analysis_text if analysis_text is not None else caller_text
        )
        if candidate_payload.wrapped:
            payload_industrial = industrial_preprocess(
                _neutralize_forged_markers(candidate_payload.inner),
                industrial_query, industrial.limits,
                gap_marker=adapter_gap, allow_reports=not no_table, reports_only=True,
            )
            if payload_industrial.hard_fail_open:
                industrial = replace(
                    industrial, hard_fail_open=True,
                    reason='tool payload: ' + payload_industrial.reason,
                    format_result=payload_industrial.format_result,
                )
    return industrial, degraded, payload_industrial


def _kept_line_ratio(  # type: ignore[no-untyped-def]
    *,
    kept,
    lines,
    scored,
):
    """The share of lines covered by kept blocks. Returns line_keep."""
    line_keep = 0
    if lines:
        kept_line_idx = set()
        for b in scored:
            if b["id"] in kept:
                for i in range(b["start"], b["end"] + 1):
                    kept_line_idx.add(i)
        line_keep = len(kept_line_idx) / max(1, len(lines))  # type: ignore[assignment]
    return line_keep


def _score_with_degraded_view(
    *,
    blocks: Any,
    content_type: Any,
    degraded: Any,
    query: Any,
    score_lines: Any) -> Any:
    """Optionally replace each block's scoring text with a bounded head+tail view (output stays byte-exact), then score the blocks. Returns scored."""
    if degraded:
        # Score a bounded head+tail view per block. _render emits exact
        # spans from `lines`, and citation digests use `full_text`, so the
        # judge sees the shrink while output stays byte-exact.
        for b in blocks:
            full = b["text"]
            if len(full) > _DEGRADED_VIEW_HEAD + _DEGRADED_VIEW_TAIL + 64:
                b["full_text"] = full
                omitted = len(full) - _DEGRADED_VIEW_HEAD - _DEGRADED_VIEW_TAIL
                b["text"] = (
                    f"{full[:_DEGRADED_VIEW_HEAD]}\n"
                    f"[… {omitted} chars omitted …]\n"
                    f"{full[-_DEGRADED_VIEW_TAIL:]}"
                )
    scored = _score_blocks_memo(
        score_lines, blocks, query or "", content_type, degraded=degraded
    )
    return scored


def _recursion_noop_result(
    *,
    caller_text: Any,
    requested_mode: Any) -> Any:
    """The no-op result for input that is already compressed (recursion guard)."""
    tokens = estimate_tokens(caller_text)
    return CompressResult(
        compressed_text=caller_text,
        original_tokens=tokens,
        kept_tokens=tokens,
        tokens_saved_pct=0.0,
        policy_name="local-noop-recursion",
        mode=requested_mode,
        keep_ratio=1.0,
        tokens_saved=0,
        kept_line_ratio=1.0,
        compression_risk="low",
        confidence=1.0,
        fail_open=True,
        reasons=["input already compressed (recursion guard)"],
    )


def _reuse_probe_or_none(
    *,
    anchor_lines: Any,
    caller_query: Any="",
    cache_prefix: Any,
    caller_text: Any,
    ccr: Any,
    ccr_dir: Any,
    chosen_probe: Any,
    decision_cache: Any,
    log_dir: Any,
    query_as_given: Any,
    strategy: Any,
    summary_endpoint: Any) -> Any:
    """Reuse the result of the probe that chose the objective when the call allows it. Returns None when the normal path must run."""
    probe_ccr = bool(ccr) and (strategy or "extract").strip().lower() == "extract"
    if (
        _REUSE_PROBE_RESULT
        and chosen_probe is not None
        and (not ccr or probe_ccr)
        and not cache_prefix
        and decision_cache is None
        and log_dir is None
        and summary_endpoint is None
    ):
        reused = _finalize_reused_probe(chosen_probe, query_as_given, anchor_lines)
        if anchor_lines:
            reused = _rebase_anchored(reused, caller_text, caller_query)
        if ccr and isinstance(chosen_probe.ccr, dict) and chosen_probe.ccr.get("deferred"):
            try:
                info = _ccr_store(caller_text, ccr_dir)
            except OSError:
                info = None
            if info is not None:
                return dataclasses.replace(reused, ccr=info)
            # Store refused/failed — fall through to the normal path, which
            # retries the store and strips the marker on failure.
        else:
            return reused
    return None


def _uses_uniform_crlf(text: str) -> bool:
    """Whether every line ending in ``text`` is CRLF."""
    crlf = text.count("\r\n")
    return crlf > 0 and text.count("\n") == crlf and text.count("\r") == crlf


def _uses_mixed_newlines(text: str) -> bool:
    crlf = text.count("\r\n")
    lf = text.count("\n") - crlf
    cr = text.count("\r") - crlf
    return (crlf > 0) + (lf > 0) + (cr > 0) > 1


def _lines_with_endings(text: str) -> list[tuple[str, str]]:
    lines: list[tuple[str, str]] = []
    start = 0
    for match in _PIN_LINE_BREAK_RE.finditer(text):
        lines.append((text[start:match.start()], match.group(0)))
        start = match.end()
    if start < len(text):
        lines.append((text[start:], ""))
    return lines


def _collapsed_blank_source_indices(lines: list[str], source: str) -> list[int | None] | None:
    """Source row indexes for ``lines`` when they are exactly blank-collapsed source rows."""
    source_rows = _norm_newlines(strip_ansi(source)).split("\n")
    # Paths that end in blank collapsing apply only row-preserving rewrites
    # first; replay those rewrites so the indexes stay aligned.
    compacted = _compact_progress_lines(source_rows)
    row_variants = [compacted]
    folded = _fold_repeated_sentences(compacted)
    if folded != compacted:
        row_variants.append(folded)

    for rows in row_variants:
        collapsed: list[str] = []
        mapping: list[int | None] = []
        blanks = 0
        for source_index, line in enumerate(rows):
            if not line.strip():
                blanks += 1
                if blanks > 1:
                    continue
            else:
                blanks = 0
            collapsed.append(line)
            mapping.append(source_index)
        if collapsed == lines:
            return mapping
    return None


def _verbatim_subsequence_row_map(lines: list[str], source: str) -> list[int | None]:
    """Map unchanged working rows to source rows in order; rewritten rows get ``None``."""
    source_rows = _neutralize_forged_markers(
        _norm_newlines(strip_ansi(source))
    ).split("\n")
    positions: dict[str, list[int]] = collections.defaultdict(list)
    for index, row in enumerate(source_rows):
        positions[row].append(index)
    source_counts = collections.Counter(source_rows)
    working_counts = collections.Counter(lines)
    conflicting = {
        line
        for line, ending in _source_endings_by_line(_lines_with_endings(source)).items()
        if ending is None
    }
    mapping: list[int | None] = []
    cursor = 0
    for line in lines:
        candidates = positions.get(line, [])
        at = bisect.bisect_left(candidates, cursor)
        if at < len(candidates) and not (
            line in conflicting and working_counts[line] != source_counts[line]
        ):
            found = candidates[at]
            mapping.append(found)
            cursor = found + 1
        else:
            mapping.append(None)
    return mapping


def _line_source_row_map(lines: list[str], source: str) -> tuple[list[int | None], int] | None:
    """Working-row to source-row map when the rows are traceable."""
    source_lines = _lines_with_endings(source)
    source_count = len(source_lines)
    trailing_empty = len(lines) == source_count + 1 and not lines[-1]
    row_map: list[int | None] | None = None
    if len(lines) == source_count or trailing_empty:
        if all(
            lines[index] == strip_ansi(source_lines[index][0])
            for index in range(source_count)
        ):
            row_map = list(range(len(lines)))
    if row_map is None:
        row_map = _collapsed_blank_source_indices(lines, source)
    if row_map is None:
        row_map = _verbatim_subsequence_row_map(lines, source)
    return row_map, source_count


def _kept_source_indices(
    lines: list[str],
    source: str,
    scored: list[dict[str, Any]] | None,
    kept: set[int],
    emitted_blocks: list[dict[str, Any]] | None = None,
) -> list[int] | None:
    """Original row indexes emitted from kept blocks when their source rows are traceable."""
    if scored is None:
        return None
    mapped = _line_source_row_map(lines, source)
    if mapped is None:
        return None
    row_map, source_count = mapped
    indices: list[int] = []
    seen: set[int] = set()
    block_order = emitted_blocks if emitted_blocks is not None else sorted(scored, key=lambda item: item["start"])
    for block in block_order:
        if block["id"] not in kept:
            continue
        end = block.get("render_end", block["end"])
        for index in range(block["start"], end + 1):
            if index >= len(row_map):
                continue
            source_index = row_map[index]
            if source_index is not None and source_index < source_count and source_index not in seen:
                seen.add(source_index)
                indices.append(source_index)
    return indices


def _source_endings_by_line(source_lines: list[tuple[str, str]]) -> dict[str, str | None]:
    """Line ending by ANSI-stripped text; ``None`` when repeats conflict."""
    endings: dict[str, str | None] = {}
    for content, ending in source_lines:
        key = strip_ansi(content)
        if key not in endings:
            endings[key] = ending
        elif endings[key] != ending:
            endings[key] = None
    return endings


def _protected_row_source_indices(protected_lines: list[str], source: str) -> list[int | None]:
    """Map protected working rows back to source rows after whole-row filtering."""
    source_rows = _neutralize_forged_markers(
        _norm_newlines(strip_ansi(source))
    ).split("\n")
    mapping: list[int | None] = []
    cursor = 0
    for row in protected_lines:
        found: int | None = None
        while cursor < len(source_rows):
            index = cursor
            cursor += 1
            if source_rows[index] == row:
                found = index
                break
        mapping.append(found)
    return mapping


def _inserted_indices_in_output(
    output: str,
    source_lines: list[tuple[str, str]],
    added_indices: list[int],
    candidate_mask: list[bool] | None = None,
) -> list[int | None]:
    """Output-line source indexes for original rows inserted by the fact floor.

    A floor candidate is chosen only when its exact text is absent from the
    pre-floor extract, so every matching output row is one of those inserts.
    """
    output_lines = _PIN_LINE_BREAK_RE.split(output)
    added_by_key: dict[str, list[int]] = collections.defaultdict(list)
    for source_index in added_indices:
        if source_index < len(source_lines):
            added_by_key[strip_ansi(source_lines[source_index][0])].append(source_index)
    output_indices: list[int | None] = [None] * len(output_lines)
    for position, content in enumerate(output_lines):
        if candidate_mask is not None and (
            position >= len(candidate_mask) or not candidate_mask[position]
        ):
            continue
        key = strip_ansi(content)
        if added_by_key.get(key):
            output_indices[position] = added_by_key[key].pop(0)
    return output_indices


def _positions_after_ordered_insert(
    before_lines: list[str],
    before_positions: list[int | None],
    after_lines: list[str],
) -> tuple[list[int | None], list[bool]]:
    """Positions after line insertion when every prior line survives in order.

    Any deletion or reorder makes the alignment uncertain, so all inherited
    positions are dropped rather than guessed; inserted-row positions can
    still be overlaid exactly by the fact-floor scan.
    """
    aligned: list[int | None] = [None] * len(after_lines)
    matched = [False] * len(after_lines)
    if len(before_lines) != len(before_positions):
        return aligned, matched
    cursor = 0
    for position, line in enumerate(after_lines):
        if cursor < len(before_lines) and line == before_lines[cursor]:
            aligned[position] = before_positions[cursor]
            matched[position] = True
            cursor += 1
    if cursor != len(before_lines):
        return [None] * len(after_lines), [False] * len(after_lines)
    return aligned, matched


def _restore_source_line_endings(
    output: str,
    source: str,
    preferred_indices: list[int] | None = None,
    output_indices: list[int | None] | None = None,
) -> str:
    """Restore each recognizable output line's own source ending.

    Engine-written lines have no source counterpart and keep the ending the
    renderer already gave them. Repeated source lines with conflicting endings
    are ambiguous, so only complete emission-order provenance or unambiguous
    endings are restored."""
    source_lines = _lines_with_endings(source)
    output_lines = _lines_with_endings(output)
    if not source_lines or not output_lines:
        return output
    endings = _source_endings_by_line(source_lines)
    preferred_positions: dict[str, list[int]] = collections.defaultdict(list)
    if preferred_indices is not None:
        for pref_index in preferred_indices:
            preferred_positions[strip_ansi(source_lines[pref_index][0])].append(pref_index)
    output_counts = collections.Counter(strip_ansi(content) for content, _ in output_lines)
    positional_counts: collections.Counter[str] = collections.Counter()
    unpositioned_counts: collections.Counter[str] = collections.Counter()
    if output_indices is not None:
        for position in range(len(output_lines)):
            source_index = (
                output_indices[position] if position < len(output_indices) else None
            )
            key = strip_ansi(output_lines[position][0])
            if source_index is not None and source_index < len(source_lines):
                positional_counts[key] += 1
            else:
                unpositioned_counts[key] += 1
    preferred_offsets: dict[str, int] = {}
    restored: list[str] = []
    for output_index, (content, current_ending) in enumerate(output_lines):
        ending: str | None = None
        key = strip_ansi(content)
        if output_indices is not None and output_index < len(output_indices):
            source_index = output_indices[output_index]
            if source_index is not None and source_index < len(source_lines):
                ending = source_lines[source_index][1]
        preferred = preferred_positions.get(key, [])
        at = preferred_offsets.get(key, 0)
        if (
            ending is None
            and not unpositioned_counts[key]
            and len(preferred) == output_counts[key] - positional_counts[key]
            and at < len(preferred)
        ):
            source_index = preferred[at]
            ending = source_lines[source_index][1]
            preferred_offsets[key] = at + 1
        if ending is None:
            # Without kept-row provenance, a repeated line with conflicting
            # endings is ambiguous. Guessing by occurrence order can copy a
            # newline into the wrong physical record; keep the renderer's
            # ending instead. Unambiguous repeats still resolve here.
            ending = endings.get(key)
        if ending is None or (not ending and output_index + 1 < len(output_lines)):
            # Only the final output line may borrow an unterminated source
            # ending; anywhere else it would fuse two output rows.
            ending = current_ending
        restored.append(content + ending)
    return "".join(restored)


def _reject_seq_constant(value: str) -> None:
    raise ValueError("non-finite JSON constant")


_SEQ_JSON_DECODER = json.JSONDecoder(parse_constant=_reject_seq_constant)
_SEQ_JSON_WS = " \t"


def _seq_eof_payload_complete(record: str) -> bool:
    """True when an unchanged RFC 7464 EOF record is independently known
    complete: a self-delimiting JSON value, or a number already closed by
    JSON whitespace. A bare number flush against EOF may be clipped and a
    malformed or partial value is ambiguous, so both stay unterminated.
    ``NaN``/``Infinity``/``-Infinity`` are not JSON texts — the NDJSON
    parser rejects them, so the probe does too and they stay ambiguous."""
    payload = record[1:] if record.startswith("\x1e") else record
    payload = payload.lstrip(_SEQ_JSON_WS)
    try:
        value, end = _SEQ_JSON_DECODER.raw_decode(payload)
    except (ValueError, RecursionError):
        # a payload nested past the interpreter limit is ambiguous too —
        # treat it like any other unparseable tail, never crash.
        return False
    if payload[end:].strip(_SEQ_JSON_WS):
        return False
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return True
    return end < len(payload)


def _compress_context_impl(
    context: str,
    query: str | Iterable[str],
    *,
    mode: str = "adaptive",
    budget_ratio: Optional[float] = None,
    ccr: bool = True,
    cache_prefix: bool = False,
    citations: bool = True,
    ccr_dir: str | Path = DEFAULT_CCR_DIR,
    decision_cache: Optional[dict[Any, Any]] = None,
    strategy: str = "extract",
    ambiguity_fail_open: bool = False,
    reorder_best: bool = False,
    semantic_tier: Any = None,
    log_dir: str | Path | None = None,
    pin_patterns: Optional[list[str]] = None,
    pin_recent: int = 0,
    min_savings_ratio: float = 0.10,
    degraded_view: bool = False,
    summary_endpoint: str | None = None,
    summary_models: Iterable[str] | str | None = None,
    summary_timeout: float | None = None,
    summary_allow_remote: bool | None = None,
    limits: IndustrialLimits | None = None,
    derive_query: bool = False,
    anchor_errors: bool = False,
    prose_brief: bool = False,
    gap_marker: Callable[[int, int], str] | None = None,
    recursion_markers: Iterable[str] = (),
    artifact_markers: Iterable[str] = (),
    content_hint: str | None = None,
    inline_short_gaps: bool = False,
    selector_query: str | None = None,
    _ccr_defer: bool = False,
    _internal_sample: bool = False,
) -> CompressResult:
    """Query-aware extractive compression of ``context``.

    New in 1.4.0 (all optional, defaults keep 1.3.x behaviour):
    ``prose_brief`` (1.6.0, opt-in)
        With no usable query (empty or filler, no derived or error-anchored objective) on content routed
        as ``text``, keep a structure-preserving extractive brief instead of failing open: the first and
        last block, the first paragraph of every repeat group (exact repeats modulo digits, case and whitespace — script-agnostic, so CJK needs no word segmentation; a paragraph differing by any word is never collapsed) and any repeat that carries data
        (amounts, percentages, ids, long numbers, decimals, dates). Risk is at least ``medium``;
        receipts mark ``query_source="prose-brief"``. Over 90% kept still fails open.

    ``gap_marker(omitted_chars, total_chars) -> str``
        Replaces every gap marker the renderer emits when ``citations=False``
        — including a leading gap (kept text starts after line 0) and a
        trailing gap — with the caller's own marker text. ``omitted_chars`` is
        the length of the dropped span (its lines joined with ``"\\n"``),
        ``total_chars`` the length of ``context``. Adjacent dropped blocks
        yield exactly one marker. ``None`` keeps the historical ``[…]``.
    ``recursion_markers``
        Extra strings that mark input as already compressed: if any line of
        the input starts with one (after ``lstrip``) the call is a no-op with
        ``policy_name="local-noop-recursion"``. Matching is explicit and
        anchored; nothing is guessed (a host's own marker text only counts if
        the caller passes it).
    ``artifact_markers``
        Strings naming the caller's own compression artifacts (e.g. a host's
        banner prefix). Lines that are just such a marker are screened like
        the engine's own artifact spans: sparse occurrences are stripped
        before analysis, input dominated by marker lines no-ops. Unlike
        ``recursion_markers`` a single forged occurrence cannot disable
        compression, so this is the safe channel for attacker-influenceable
        tool output.
    ``content_hint``
        One of ``None, "code", "numbered_code", "log", "json", "text",
        "diff", "grep", "test"`` (anything else raises ``ValueError``).
        ``"code"``/``"numbered_code"`` skip the CSV/TSV/YAML paths and route
        as code so function bodies survive (``"log"`` skips them too: a log is
        never a table); ``"numbered_code"`` additionally
        means each line carries a ``N\\t`` or ``N|`` gutter, which stays in the
        output and is ignored for scoring. ``"log"``/``"json"``/``"text"``
        force that routing. ``"diff"``/``"grep"``/``"test"`` are recorded in
        the receipt and otherwise behave like ``None``. The hint is always
        recorded in ``receipt["content_hint"]``.

    ``inline_short_gaps`` (1.4.1)
        With ``gap_marker`` set, a dropped span whose marker would not be
        shorter than the span itself is kept verbatim instead. Off by
        default: 1.4.0 output is unchanged byte for byte.
    """
    caller_text = str(context or "")
    if limits is not None and not isinstance(limits, IndustrialLimits):
        raise TypeError(
            f"limits must be an IndustrialLimits instance, got {type(limits).__name__}"
        )
    if content_hint is not None and (
        not isinstance(content_hint, str) or content_hint not in _CONTENT_HINTS
    ):
        raise ValueError(
            f"unknown content_hint {content_hint!r} "
            f"(expected None or one of {', '.join(sorted(_CONTENT_HINTS))})"
        )
    if gap_marker is not None and not callable(gap_marker):
        raise TypeError("gap_marker must be callable as gap_marker(omitted_chars, total_chars)")
    if inline_short_gaps and gap_marker is not None and not _inlines_short(gap_marker):
        gap_marker = InliningGapMarker(gap_marker)
    code_hint = content_hint in _CODE_HINTS
    no_table = content_hint in _NO_TABLE_HINTS
    recursion_markers = _marker_tuple(recursion_markers)  # a generator is read once
    artifact_markers = _marker_tuple(artifact_markers, "artifact_markers")
    unwrapped_payload = unwrap_tool_payload(caller_text).inner
    # Caller-declared artifact markers (a host's own compression banners) join
    # the noise screen with the same sparse-strip / dominant-no-op treatment as
    # the engine's spans. An internal sample screens every marker EXCEPT the
    # ``[…]`` separators ``_huge_sample`` itself inserts — only those are exempt.
    declared_markers = tuple(
        m2 for m2 in (strip_ansi(m) for m in artifact_markers) if m2
    )  # ANSI-stripped like the lines they must match: a colorized banner is
    # still a banner.
    declared_res = tuple(
        re.compile(
            _ARTIFACT_NOISE_LEAD + re.escape(m)
            + r"(?:[ \t]{0,40}[^A-Za-z_\s][^\r\n]{0,300})?" + _ARTIFACT_NOISE_TAIL
        )
        for m in declared_markers
    )
    noise_res = (_ARTIFACT_NOISE_RES[1:] if _internal_sample else _ARTIFACT_NOISE_RES) + declared_res
    noise_tokens = (
        _ARTIFACT_NOISE_TOKENS[1:] if _internal_sample else _ARTIFACT_NOISE_TOKENS
    ) + declared_markers
    malformed_numeric_allowed = set()
    if content_hint in (None, "grep"):
        malformed_numeric_allowed.add("grep")
    if content_hint in (None, "test"):
        malformed_numeric_allowed.update(("docker_build", "maven", "vmstat"))
    malformed_scan_chars = (limits or IndustrialLimits()).max_input_chars
    malformed_numeric_reason = None
    allowed_numeric_kinds = frozenset(malformed_numeric_allowed)
    for malformed_source in (caller_text,):
        if not malformed_numeric_allowed or len(malformed_source) > malformed_scan_chars:
            continue
        ansi_source = (
            strip_ansi(malformed_source)
            if "\x1b" in malformed_source
            else malformed_source
        )
        # A scan of only the raw input is not the scan format detection makes:
        # adapters see ANSI-free text, with sparse artifact-marker lines
        # removed, and a JSON envelope recovered from either view is decoded
        # before those same two cleanups run inside it. Check those bounded
        # views while the caller original remains the text any fail-open
        # result returns.
        def clean_numeric_artifacts(view: str) -> str:
            # The token/shape test only avoids rebuilding an identical view;
            # every distinct bounded view is still scanned below.
            if noise_res and (
                any(tok in view for tok in noise_tokens)
                or _ARTIFACT_SHAPE_RE.search(view) is not None
            ):
                return _strip_artifact_noise(view, noise_res)
            return view

        numeric_sources = [ansi_source]
        cleaned_numeric_view = clean_numeric_artifacts(ansi_source)
        if cleaned_numeric_view != ansi_source:
            numeric_sources.append(cleaned_numeric_view)
        numeric_views = []
        for numeric_source in numeric_sources:
            numeric_views.append(numeric_source)
            numeric_payload = unwrap_tool_payload(numeric_source)
            if not numeric_payload.wrapped:
                continue
            payload_view = (
                strip_ansi(numeric_payload.inner)
                if "\x1b" in numeric_payload.inner
                else numeric_payload.inner
            )
            numeric_views.append(payload_view)
            cleaned_payload_view = clean_numeric_artifacts(payload_view)
            if cleaned_payload_view != payload_view:
                numeric_views.append(cleaned_payload_view)
        for numeric_view in numeric_views:
            malformed_numeric_reason = malformed_numeric_agent_row(
                numeric_view,
                allowed_numeric_kinds,
            )
            if malformed_numeric_reason is not None:
                break
        if malformed_numeric_reason is not None:
            break
    if malformed_numeric_reason is not None:
        # Exact fail-open needs no objective, and must not pay for or reuse the
        # recursive error-anchor probes ordinary resolution can run.
        query = query if isinstance(query, str) else " ".join(query)
        query_as_given = query
        derived_terms: list[str] = []
        anchor_lines: list[int] = []
        chosen_probe: Any = None
    else:
        query, query_as_given, derived_terms, anchor_lines, chosen_probe = _resolve_objective(
            ambiguity_fail_open=ambiguity_fail_open, anchor_errors=anchor_errors,
            budget_ratio=budget_ratio, caller_text=caller_text, ccr=ccr, ccr_dir=ccr_dir,
            citations=citations, content_hint=content_hint, degraded_view=degraded_view,
            derive_query=derive_query, gap_marker=gap_marker, inline_short_gaps=inline_short_gaps,
            limits=limits, min_savings_ratio=min_savings_ratio, mode=mode, pin_patterns=pin_patterns,
            pin_recent=pin_recent, prose_brief=prose_brief, query=query,
            recursion_markers=recursion_markers, artifact_markers=artifact_markers,
            reorder_best=reorder_best, semantic_tier=semantic_tier,
            strategy=strategy,
        )
    # 1.10.0: the caller's own words, as the confidence basis reads them (before anchors or derived terms), and the
    # query cut to the terms the text contains when it has many (a tool call plus a long user message).
    caller_query = "" if _is_filler_query(query_as_given) else (query_as_given or "")
    if not anchor_lines and not derived_terms and caller_query:
        caller_query = _prune_query(caller_query, caller_text)
        query = caller_query
    # 1.10.0 (S5, E4): ``selector_query`` is the GATE for the destructive selector pre-filters
    # (CSV rows, flat records, JSON crush, filler comments, log template selection): when the
    # caller supplies one that carries no distinctive selectors, none of those stages runs — a
    # producing call's terms alone never delete a line. When they do run they select on the FULL
    # ``query`` (user terms and the producing call's terms), so a line that only matches a call
    # term is kept. ``selector_query=None`` gates on ``query`` itself, as before. Scoring,
    # selection and confidence always use ``query``.
    gated_query = query if selector_query is None or query_has_distinctive_selectors(selector_query) else ""
    reused_result = (
        None
        if malformed_numeric_reason is not None
        else _reuse_probe_or_none(
            anchor_lines=anchor_lines, caller_query=caller_query, cache_prefix=cache_prefix, caller_text=caller_text, ccr=ccr,
            ccr_dir=ccr_dir, chosen_probe=chosen_probe, decision_cache=decision_cache, log_dir=log_dir,
            query_as_given=query_as_given, strategy=strategy, summary_endpoint=summary_endpoint,
        )
    )
    if reused_result is not None:
        return reused_result  # type: ignore[no-any-return]
    requested_mode, mode_norm, pin_recent, min_savings_ratio = _normalise_options(
        min_savings_ratio=min_savings_ratio,
        mode=mode,
        pin_recent=pin_recent,
    )
    # Recursion guard (Claude Code teardown inspired): Tameru output fed
    # back as input would nest wrappers and could drop the CCR pointer
    # that makes earlier drops recoverable. Refuse to compact our own
    # output — the caller already has the compacted form.
    # Recursion and secret screens also judge the unwrapped payload: inside a
    # JSON tool envelope a marker can hide behind a ``[`` escape and a
    # line-start credential behind a ``\n`` escape.
    _static_markers = tuple(m for m in _RECURSION_MARKERS_STRICT if not m.startswith("[CC-Retrieve"))
    now = time.time()

    def _engine_output(text: str) -> bool:
        # ANCHORED, not "anywhere in the text". A bare substring test let any
        # document that merely *mentions* the wrapper — the project's own
        # README, a docs page inside a code fence, a grep hit reporting
        # "found '<compressed_context' in docs/USAGE.md", or one tool line
        # quoting the tag — disable compaction for the whole input (100% ->
        # 0% saved, policy local-noop-recursion, no fail-open reasons a host
        # could act on). The engine only ever emits these markers at the start
        # of a line, so that is the shape the guard must require. This is the
        # same anchored rule caller-declared ``recursion_markers`` already use,
        # and it judges a JSON tool envelope's decoded payload too.
        if _has_anchored_marker(text, _static_markers):
            # A ``[tameru:…]`` line is a structured-report header or a
            # redaction marker. A real engine output is largely made of them;
            # one such line appended to a log must not disable compaction of
            # the whole log (the savings-DoS the wrapper tag once caused).
            # The long ``[tameru:report`` prefix is unambiguous and stays
            # unconditional; the bare prefix needs dominance.
            if any(m in _RECURSION_MARKERS for m in _static_markers if m in text):
                return True
            non_empty = [ln for ln in text.splitlines() if ln.strip()]
            if non_empty:
                heads = sum(1 for ln in non_empty if ln.lstrip().startswith("[tameru:"))
                if heads and heads * 10 >= len(non_empty) * 3:
                    return True
        # A [CC-Retrieve: <hash>] marker counts only when retrieve() could
        # still recover it: a forged pointer, an expired record or an
        # unreadable store is plain input, not our own output — and may not
        # disable compaction. It must also be a line of its own: the engine
        # appends the pointer as its own line, so a pointer merely quoted
        # inside a log line is content, not engine structure.
        for ccr_hash in _anchored_pointer_hashes(text):
            fp = Path(ccr_dir) / f"{ccr_hash}.json"
            try:
                data = _read_ccr_record(fp)
            except (OSError, UnicodeError, ValueError, RecursionError):
                # ValueError covers JSONDecodeError + the int-digit limit.
                continue
            if not isinstance(data, dict) or data.get("hash") != ccr_hash:
                continue
            metadata = _ccr_metadata(data)
            if (
                metadata is not None
                and metadata[0] <= now + CCR_MAX_CLOCK_SKEW_SECONDS
                and now - metadata[0] <= metadata[1]
            ):
                return True
        return False

    if (
        _engine_output(caller_text)
        or (unwrapped_payload != caller_text and _engine_output(unwrapped_payload))
        or (_has_anchored_marker(caller_text, recursion_markers))
    ):
        return _recursion_noop_result(  # type: ignore[no-any-return]
            caller_text=caller_text,
            requested_mode=requested_mode,
        )
    # Weak artifact markers (elision lines, ``[tameru:…]`` spans and any
    # caller-declared ``artifact_markers``) are contamination-aware: an input that is *mostly* marker lines is
    # a compressed artifact and no-ops, but a single forged marker line must
    # not disable compression of a whole document (savings-DoS) — and must not
    # sail through the extract looking like engine structure. Sparse noise is
    # stripped line-wise and the remainder compresses normally. Both the
    # dominance check and the strip run on the PAYLOAD lines: inside a JSON
    # tool envelope the whole wrapper is one line, so a single inner marker
    # would otherwise no-op the envelope (and a ``\\u2026``-escaped marker
    # would dodge the scan entirely). ``caller_text`` itself keeps the true
    # original — fail-open paths must return it byte-for-byte and CCR must
    # archive it — so the strip is applied to the working text below, not
    # rebound here.
    artifact_contaminated = False
    # The token gate judges the ANSI-stripped text too when escapes are present:
    # a color change inside the marker would otherwise hide it from the scan
    # that itself strips ANSI per line.
    gate_text = strip_ansi(unwrapped_payload) if "\x1b" in unwrapped_payload else unwrapped_payload
    # The token gate is a cheap reject for the common case; the shape gate
    # catches the structural folds (``... 300 of 301 rows omitted``, a diff
    # stat header) that carry no distinctive token at all.
    if noise_res and (
        any(tok in gate_text for tok in noise_tokens)
        or _ARTIFACT_SHAPE_RE.search(gate_text) is not None
    ):
        noise = _artifact_noise_lines(unwrapped_payload, noise_res)
        if noise:
            non_empty = sum(1 for ln in unwrapped_payload.split("\n") if ln.strip())
            if len(noise) * 10 >= non_empty * 3:
                return _recursion_noop_result(  # type: ignore[no-any-return]
                    caller_text=caller_text,
                    requested_mode=requested_mode,
                )
            artifact_contaminated = True
    # Sparse noise is stripped from the ANALYSIS copy once, so format
    # detection, pin-recent and the protection pool all see marker-free text
    # while ``caller_text`` stays byte-for-byte for fail-open and CCR. The
    # strip only reaches lines at this level — a marker inside a JSON
    # envelope is still hidden here and gets stripped post-unwrap below.
    analysis_text = (
        _strip_artifact_noise(caller_text, noise_res) if artifact_contaminated else caller_text
    )
    secret_in_input = _contains_secret(caller_text) or (
        unwrapped_payload != caller_text and _contains_secret(unwrapped_payload)
    )
    savings_gate = False
    degraded = False
    # content_hint code/numbered_code (and log): the caller says what this is,
    # so the format adapters (CSV/TSV/YAML row and subtree selection, which
    # treat code with commas or colons — or a log with "12:00:00,123"
    # timestamps — as a table) must not run. An empty selector query makes the
    # adapter decline; the query-size limit is still enforced by passing the
    # real query when it is over the limit.
    industrial_query = gated_query or ""
    if no_table and len(industrial_query) <= (limits or IndustrialLimits()).max_query_chars:  # type: ignore[arg-type]
        industrial_query = ""
    # v1.4.0 (E8 completion): adapter cuts carry the caller's marker; the
    # total they report is always the caller's original length.
    adapter_gap = (
        None
        if gap_marker is None
        else (
            InliningGapMarker(lambda omitted, _total, kind="other": call_gap_marker(  # type: ignore[misc]
                gap_marker, omitted, len(caller_text), kind))
            if _inlines_short(gap_marker)
            else (lambda omitted, _total, kind="other": call_gap_marker(
                gap_marker, omitted, len(caller_text), kind))
        )
    )
    original_text = _neutralize_forged_markers(_norm_newlines(caller_text))
    # 1.10.0 (S5, E5): the protected fact lines and the density flag are computed on the caller's
    # original text — the unwrapped payload when the caller wrapped it — BEFORE the industrial and
    # format adapters below may delete a line, so protection knows every fact before any stage can
    # drop one. Density (sparsity rule B) is decided once here; ``_FACT_OFF`` keeps the machinery
    # off through every later stage on a dense original.
    # Decode the RAW envelope, not the neutralized one: the neutralizer cannot
    # see fences still escaped inside the JSON string, so it would rewrite a
    # marker that the decode later reveals as fenced — and the floors would
    # then restore a fullwidth copy beside the working text's verbatim one.
    # Normalize plain caller text only after control bytes are gone: a CR and
    # LF separated by ANSI are one caller-visible line ending, while early
    # normalization invents a blank row stripping cannot rejoin.
    pin_payload = unwrap_tool_payload(caller_text)
    protected_payload = pin_payload
    if (
        not protected_payload.wrapped
        and artifact_contaminated
        and analysis_text is not caller_text
    ):
        # The same leading-marker case as the working text: the protected
        # view is the envelope's decoded body, not the serialized wrapper —
        # otherwise _restore_facts could splice raw JSON back into a log.
        pin_payload = unwrap_tool_payload(analysis_text)
        protected_payload = unwrap_tool_payload(analysis_text)
    protected_source = protected_payload.inner
    if artifact_contaminated:
        # Marker lines are noise: they must not be analysable as protected
        # facts, error exemplars or outcome lines, or the floors would restore
        # them right back into the extract.
        protected_source = _strip_artifact_noise(protected_source, noise_res)
    # The decoded body (and the analysis_text fallback) can still carry a
    # marker-shaped span — the floors restore lines verbatim, so they must
    # come from the same marker-free copy the working text uses.
    protected_source = _neutralize_forged_markers(_norm_newlines(strip_ansi(protected_source)))
    # One split shared by both protection passes (S7): the fact memo and the break
    # scan each used to split the same text — a second line-objects copy at 1M.
    protected_lines = protected_source.split("\n")
    newline_protected_row_map = (
        _protected_row_source_indices(protected_lines, caller_text)
        if _uses_mixed_newlines(caller_text)
        else None
    )
    n_protected_chars = len(protected_source)
    fact_lines, fact_dense = (
        _fact_summary_lines(protected_lines)
        if n_protected_chars <= _MEMO_MAX_CHARS
        else _fact_lines_uncached(protected_lines)
    )
    _FACT_OFF.set(fact_dense)
    # Stream-break lines (a trailing status/footer of a templated dump, its one or two
    # anomalous rows) get the same selection-floor protection as S5 facts: they are not
    # fact-shaped, so the floor pool below merges them in explicitly.
    break_lines = _stream_break_lines(protected_lines, n_protected_chars)
    outcome_lines = _outcome_lines(protected_lines, n_protected_chars)
    del protected_lines
    # 1.10.0 (S5, E6): protected error exemplars — first line per error fingerprint of the same
    # original text, before any destructive stage — are exempt from the selector pre-filters and
    # adapters below (independent of ``fact_dense``). Kept as a position-ordered tuple so the
    # restores append in original line order, deterministically.
    _ERR_PROTECTED.set(tuple(
        _protected_error_exemplars(protected_source)
    ))
    # 1.10.0 (E12, floor-only calibration): outcome/landmark lines are carried
    # by the budget-bounded restores (``_restore_facts`` / ``_restore_fact_lines``)
    # only. The verbatim stage exemptions were dropped: a protected line inside
    # a repeated stream or table breaks the fold around it, and the retention
    # cost compounds past the host's compaction threshold (the oncall replay
    # flipped 1 -> 2 compactions, cost +2.8% over stock); the floor re-adds the
    # same bytes at line granularity without breaking folds.
    _OUTCOME_PROTECTED.set(frozenset(f[3] for f in outcome_lines))
    industrial, degraded, payload_industrial = _industrial_preflight(
        adapter_gap=adapter_gap, analysis_text=analysis_text,
        caller_text=caller_text, degraded=degraded,
        degraded_view=degraded_view, industrial_query=industrial_query, limits=limits,
        no_table=no_table, query=query,
    )
    if industrial.hard_fail_open or malformed_numeric_reason is not None:
        if malformed_numeric_reason is not None:
            industrial = replace(
                industrial,
                hard_fail_open=True,
                reason=malformed_numeric_reason,
            )
        return _preflight_fail_open_result(  # type: ignore[no-any-return]
            budget_ratio=budget_ratio, caller_text=caller_text, citations=citations,
            content_hint=content_hint, industrial=industrial, query_as_given=query_as_given,
            requested_mode=requested_mode, strategy=strategy,
        )
    # Pin texts compare against the neutralized decoded payload — the shape the
    # renderer emits — while the patterns match the caller-visible decoded
    # spelling, never the JSON serialization or the already-neutralized copy.
    pin_match_text = pin_payload.inner
    if artifact_contaminated:
        pin_match_text = _strip_artifact_noise(pin_match_text, noise_res)
    source_pin_texts = _source_pin_texts(
        protected_source, pin_patterns, pin_recent,
        match_text=pin_match_text,
    )
    _PINNED_LINES.set(frozenset(
        form for part in source_pin_texts for ln in part.split("\n") if ln.strip()  # type: ignore[misc]
        for form in (ln, strip_ansi(ln))
    ))
    _PINNED_BLOCK_TEXTS.set(tuple(source_pin_texts))
    industrial_text = industrial.text if industrial.applied else caller_text
    text = _norm_newlines(strip_ansi(industrial_text))
    # v1.4.0 (G9): keep the wrapper's scalar metadata (exit_code, error,
    # total_lines, ...) so it can be re-emitted ahead of the compressed body.
    tool_payload = unwrap_tool_payload(text)
    # The exact text the envelope was unwrapped from: a preserved
    # fail-open rebuilds the JSON object from this source, which may be
    # the artifact-cleaned copy when a leading marker hid it in the raw
    # caller bytes.
    tool_envelope_source = text
    if (
        not tool_payload.wrapped
        and artifact_contaminated
        and analysis_text is not caller_text
    ):
        # A marker line ahead of a JSON envelope hides it in the original —
        # the cleaned view still parses, so the wrapper's scalar metadata
        # (exit_code, error, total_lines) is recovered, not dropped. Only a
        # successful unwrap may rebind ``tool_payload``: an unwrapped result's
        # ``inner`` is the cleaned text itself, which would silently discard
        # an industrial transform already applied to ``text``.
        cleaned_payload = unwrap_tool_payload(analysis_text)
        if cleaned_payload.wrapped:
            # The recovered body gets the same recursion screen the outer
            # guard ran on the original's unwrap: an inner made only of
            # engine markers no-ops instead of degrading to empty output.
            # ``_engine_output`` — not a raw marker scan — so a forged or
            # stale ``[CC-Retrieve: …]`` inside the envelope stays plain text
            # instead of blocking compaction of the whole payload.
            if _engine_output(cleaned_payload.inner):
                return _recursion_noop_result(  # type: ignore[no-any-return]
                    caller_text=caller_text,
                    requested_mode=requested_mode,
                )
            tool_payload = cleaned_payload
            tool_envelope_source = analysis_text
    # Plain CRLF input is scanned in a normalized LF shadow, but extracted
    # lines are caller source text. Re-emit successful extracts with the
    # caller's uniform newline convention instead of silently transliterating
    # them to LF. Wrapped JSON payloads are excluded because decoding `\n`
    # escapes can introduce semantic LF characters that were never CRLF line
    # endings in the serialized caller text. Decide only after artifact
    # cleanup has had a chance to recover an envelope hidden behind noise.
    plain_source_output = not pin_payload.wrapped and not tool_payload.wrapped
    preserve_crlf_output = plain_source_output and _uses_uniform_crlf(caller_text)
    # JSON-decoded control bytes are payload text too: the outer strip ran before
    # decoding, when they were still spelled ``\u001b``. Keep the working copy in
    # the same ANSI-free spelling plain tool output already uses.
    text = _norm_newlines(strip_ansi(tool_payload.inner))
    if payload_industrial is not None and payload_industrial.applied:
        text = payload_industrial.text
    if artifact_contaminated:
        # The working text — not ``caller_text`` — loses the noise lines, so
        # extraction, pin checks and the render never see them while the
        # original stays intact for fail-open and CCR. Stripping the unwrapped
        # payload covers JSON envelopes too.
        text = _strip_artifact_noise(text, noise_res)
    # Marker-shaped spans embedded inside real lines reach the output
    # verbatim through kept blocks — every span left in the working text is
    # forged input, so its brackets go fullwidth before any stage can emit
    # it. Engine markers (gap spans, [tameru:…] banners, the appended
    # [CC-Retrieve] pointer) are produced later and keep their brackets.
    # Adapter output needs no pass here: its caller content was neutralized
    # on the way into the adapter, and its banners/gap markers are the
    # engine's own.
    if not industrial.applied and not (
        payload_industrial is not None and payload_industrial.applied
    ):
        text = _neutralize_forged_markers(text)
    tool_meta_line = ""
    if tool_payload.wrapped and tool_payload.meta:
        # The envelope's scalar metadata is caller text too — a marker-shaped
        # span inside a field value would emit verbatim at the output head.
        # It is also a place an instruction can hide: the meta line is emitted
        # BEFORE any scoring, so a flagged value never reaches the trust
        # screen and sits at the head of the extract taking 29-38% of it.
        # Bound it, and drop the fields whose value reads as a directive.
        meta = _bounded_tool_meta(tool_payload.meta)
        tool_meta_line = _neutralize_forged_markers(_compact_json(meta)) + "\n"
    # v1.4.0 (E4): an un-hinted numbered read (`cat -n`, Hermes `N|`) is code,
    # judged on the unwrapped payload: no table detector, no supersession, the
    # gutter kept in the output but out of the scorer's view. `route_hint` is
    # what the engine routes by; the receipt still records the caller's hint.
    # A "code" hint on a numbered read means the same thing: the gutter must
    # not count as code (it made blank source lines non-blank and split
    # function bodies at the cut).
    route_hint = content_hint
    if route_hint in (None, "code") and is_numbered_code(text) and not detect_grep_lines(text):
        route_hint = "numbered_code"
        code_hint = True
        no_table = True
    # 1.10.0 (S5, E5): the industrial and payload adapters above ran before detection could see
    # the original — any protected fact line they deleted goes back now, verbatim. Record-
    # structured reports (LCOV's TN:/SF: … end_of_record) are exempt: a lone SF:/TN: line
    # without its coverage data would open an incomplete record — the record adapter owns
    # keep/drop for those, not the line-level floor.
    if not protected_source.lstrip().startswith(("TN:", "SF:")):
        text = _restore_facts(fact_lines, text, before=protected_source)
    # v1.4.0 (E5): diff and grep/rg output get their own adapters (whole hunks,
    # grouped matches) ahead of generic segmentation. The adapter's output is
    # the selection: scoring below must not undo it (see `adapter_info`).
    # ``tool_inner_text`` snapshots the sanitized payload body the adapter
    # sees: a preserved decline inside a JSON envelope re-emits this screened
    # body, never the raw decoded inner.
    tool_inner_text = text
    text, adapter_info = _select_format_adapter(
        adapter_gap=adapter_gap, caller_text=caller_text, content_hint=content_hint,
        industrial=industrial, payload_industrial=payload_industrial, query=gated_query,
        route_hint=route_hint, text=text,
    )
    # 1.10.0 (S5, E5): the format-adapter path is also a destructive stage — a protected fact
    # line it cut goes back here too, so it can reach selection and the floor. When a record
    # adapter (diff hunks, grep groups, whole YAML documents, report formats) claimed the text
    # its whole-record cut stands: splicing a single fact line back would corrupt the records,
    # so only the still line-structured outcomes get the line-level restore.
    if adapter_info is None or adapter_info.get("name") == "test_output":
        text = _restore_facts(fact_lines, text, before=protected_source)
    if not text.strip():
        if caller_text.strip():
            tokens = estimate_tokens(caller_text)
            return CompressResult(
                compressed_text=caller_text, original_tokens=tokens, kept_tokens=tokens,
                tokens_saved_pct=0.0, policy_name="local-fail-open", mode=requested_mode,
                keep_ratio=1.0, compression_risk="high", confidence=0.0, fail_open=True,
                reasons=["ANSI-free payload rendered empty; preserving the original tool envelope"],
            )
        return CompressResult(
            compressed_text="", policy_name="noop", mode=requested_mode
        )
    ambiguity_fail_open = bool(ambiguity_fail_open)

    strategy_norm = (strategy or "extract").strip().lower()
    json_selected = False
    if adapter_info is None and not code_hint:
        # The clear strategy judges the caller's payload, never the rewritten document.
        json_source = _clear_tool_payloads(text) if strategy_norm == "clear" else text
        selected, json_info = _select_json_document(
            json_source, str(gated_query or ""), route_hint=route_hint
        )
        if json_info is not None:
            text, adapter_info, json_selected = selected, json_info, True
    text, adapter_info = _preprocess_for_selectors(
        adapter_gap=adapter_gap,
        adapter_info=adapter_info,
        code_hint=code_hint,
        no_table=no_table,
        query=gated_query,
        text=text,
    )

    # Strategy ladder:
    #   'clear'     — drops tool-result payloads before scoring (regex-only,
    #                 zero LLM cost). Cheapest.
    #   'extract'   — default. Query-aware block scoring.
    #   'summarise' — calls a configurable OpenAI-compatible local LLM to
    #                 produce a faithful summary. Falls back to 'extract'
    #                 on any LLM failure (model down, timeout, empty response).
    #                 Highest quality, highest cost.
    if strategy_norm not in {"clear", "extract", "summarise", "auto"}:
        raise ValueError(
            f"unknown strategy {strategy!r} (expected clear/extract/summarise/auto)"
        )

    if strategy_norm == "auto":
        return _compress_auto_ladder(  # type: ignore[no-any-return]
            ambiguity_fail_open=ambiguity_fail_open, anchor_errors=anchor_errors,
            budget_ratio=budget_ratio, cache_prefix=cache_prefix, caller_text=caller_text, ccr=ccr,
            ccr_dir=ccr_dir, citations=citations, content_hint=content_hint,
            decision_cache=decision_cache, degraded_view=degraded_view, derive_query=derive_query,
            gap_marker=gap_marker, limits=limits, log_dir=log_dir,
            min_savings_ratio=min_savings_ratio, pin_patterns=pin_patterns, pin_recent=pin_recent,
            prose_brief=prose_brief, inline_short_gaps=inline_short_gaps,
            query_as_given=query_as_given, recursion_markers=recursion_markers,
            artifact_markers=artifact_markers,
            reorder_best=reorder_best, requested_mode=requested_mode, semantic_tier=semantic_tier,
            summary_allow_remote=summary_allow_remote, summary_endpoint=summary_endpoint,
            summary_models=summary_models, summary_timeout=summary_timeout,
        )

    if strategy_norm == "clear" and not json_selected:
        text = _clear_tool_payloads(text)
    elif strategy_norm == "summarise":
        summary_result = _summarise_result_or_none(
            budget_ratio=budget_ratio, caller_text=caller_text, ccr=ccr, ccr_dir=ccr_dir,
            citations=citations, content_hint=content_hint, industrial=industrial,
            original_text=original_text, query=query, query_as_given=query_as_given,
            requested_mode=requested_mode, secret_in_input=secret_in_input,
            source_pin_texts=source_pin_texts, strategy=strategy,
            summary_allow_remote=summary_allow_remote, summary_endpoint=summary_endpoint,
            summary_models=summary_models, summary_timeout=summary_timeout, text=text,
            tool_meta_line=tool_meta_line,
        )
        if summary_result is not None:
            return summary_result  # type: ignore[no-any-return]
        # LLM failed or returned a longer result — fall through to extract.
        strategy_norm = "extract"

    lines, content_type, recall_base = _split_into_lines(
        adapter_info=adapter_info,
        code_hint=code_hint,
        industrial=industrial,
        prose_brief=prose_brief,
        query=gated_query,
        route_hint=route_hint,
        text=text,
    )
    # 1.10.0: the structural pass has run (inside _split_into_lines). When the objective is empty, filler or
    # absent from the text and the fold alone clears min_savings_ratio, scoring is skipped (early exit).
    if (
        not _PINNED_LINES.get()
        and adapter_info is None and content_type == "log" and not code_hint and route_hint != "numbered_code"
        and query_has_distinctive_selectors(query or "") and _objective_is_empty_or_absent(query, original_text)  # type: ignore[arg-type]
    ):
        # An objective that names nothing present in the text selects nothing: the log is read through the
        # structural pass alone (the query-driven collapse would only guess), so the fold is the same one the
        # early exit returns and a second run over its own output changes nothing.
        lines = structural_log_pass(_compact_progress_lines(text.split("\n")))
        recall_base = "\n".join(lines)
    exit_lines = _structural_exit_lines(
        adapter_info=adapter_info, ambiguity_fail_open=ambiguity_fail_open, code_hint=code_hint,
        content_type=content_type, decision_cache=decision_cache, degraded=degraded, lines=lines,
        min_savings_ratio=min_savings_ratio, mode_norm=mode_norm, no_table=no_table,
        original_text=original_text, prose_brief=prose_brief, query=query, route_hint=route_hint,
        text=text,
    )
    structural_exit = exit_lines is not None
    if structural_exit:
        lines = exit_lines
    else:
        # Built-in anchors: a generic or absent objective on a log that carries errors is steered by the
        # error regions themselves (existing error fingerprints; no extra probe run).
        built_in = _builtin_anchor_lines(
            adapter_info=adapter_info, anchor_lines=anchor_lines, code_hint=code_hint,
            content_type=content_type, degraded=degraded, derived_terms=derived_terms,
            mode_norm=mode_norm, query=query, route_hint=route_hint, text=text,
        )
        if built_in:
            anchor_lines = built_in
            query = "\n".join(built_in)
            # 1.10.0 (S5, E4): ``query`` just became the built-in anchors — re-gate so the
            # second pre-filter pass sees the same query it would have without
            # ``selector_query`` (the anchor text), instead of the stale original.
            gated_query = query if selector_query is None or query_has_distinctive_selectors(selector_query) else ""
            lines, content_type, recall_base = _split_into_lines(
                adapter_info=adapter_info,
                code_hint=code_hint,
                industrial=industrial,
                prose_brief=prose_brief,
                query=gated_query,
                route_hint=route_hint,
                text=text,
            )
    # numbered_code: the "N\t" / "N|" gutter stays in the output (_render emits
    # `lines`) but is not part of the code the scorer should read.
    score_lines = lines
    if route_hint == "numbered_code":
        score_lines = [_GUTTER_RE.sub("", ln, count=1) for ln in lines]
    blocks = _segment_blocks_memo(score_lines)
    if len(blocks) > industrial.limits.max_blocks:
        return _block_limit_fail_open_result(  # type: ignore[no-any-return]
            blocks=blocks, budget_ratio=budget_ratio, caller_text=caller_text, citations=citations,
            content_hint=content_hint, industrial=industrial, query_as_given=query_as_given,
            requested_mode=requested_mode, strategy=strategy,
        )
    render_source_indices: list[int | None] | None = None
    if structural_exit:
        # 1.10.0 early exit: the objective is empty, filler or absent from the text and the structural fold
        # already clears min_savings_ratio, so scoring cannot add anything: the fold IS the result.
        scored = [
            dict(b, score=0.0, reason="structural fold", entity_hits=0, term_hits=0, rare_term_hits=0,
                 trust_risk=False, error_exemplar=False)
            for b in blocks
        ]
        kept = {b["id"] for b in scored}
        fail_open, risk, selection = False, "medium", {"path": "structural-exit"}
        compressed, recall, structural_collapse_only = "\n".join(lines), 1.0, True
    else:
        (scored, decision_cache, kept, fail_open, risk, selection, compressed, recall,
         structural_collapse_only, render_source_indices) = _score_select_render(
            adapter_info=adapter_info, ambiguity_fail_open=ambiguity_fail_open, blocks=blocks,
            budget_ratio=budget_ratio, caller_text=caller_text, citations=citations, code_hint=code_hint,
            content_type=content_type, decision_cache=decision_cache, degraded=degraded,
            gap_marker=gap_marker, lines=lines, mode_norm=mode_norm, no_table=no_table,
            original_text=original_text, pin_patterns=pin_patterns, pin_recent=pin_recent,
            prose_brief=prose_brief, query=query, recall_base=recall_base, reorder_best=reorder_best,
            score_lines=score_lines, semantic_tier=semantic_tier, text=text,
        )

    if fail_open:
        risk = "high"
        compressed = caller_text

    # 1.10.0 (S5): the selection floor — protected fact lines that survived preprocessing but missed
    # the selection go back as whole original lines. A fact line that never reached `lines` (a stage
    # outside the S5 exemptions removed it — e.g. the env-dump reducer stripping a secret-keyed
    # assignment) is not restored: the floor fixes selection losses, never safety deletions.
    non_evictable_lines: set[str] | None = None
    newline_source_lines: list[tuple[str, str]] | None = None
    newline_preferred_indices: list[int] | None = None
    newline_output_indices: list[int | None] | None = None
    if plain_source_output and _uses_mixed_newlines(caller_text):
        newline_source_lines = _lines_with_endings(caller_text)
        source_endings = _source_endings_by_line(newline_source_lines)
        non_evictable_lines = {
            line for line, ending in source_endings.items() if ending is None
        }
        if render_source_indices is not None:
            mapped_rows = _line_source_row_map(lines, caller_text)
            if mapped_rows is not None:
                row_map, source_count = mapped_rows
                newline_output_indices = []
                for row_index in render_source_indices:
                    source_index = (
                        row_map[row_index]
                        if row_index is not None and row_index < len(row_map)
                        else None
                    )
                    newline_output_indices.append(
                        source_index
                        if source_index is not None and source_index < source_count
                        else None
                    )
                newline_preferred_indices = [
                    source_index
                    for source_index in newline_output_indices
                    if source_index is not None
                ]
        if newline_preferred_indices is None:
            newline_preferred_indices = _kept_source_indices(
                lines,
                caller_text,
                scored,
                kept,
                _render_block_order(
                    scored,
                    kept,
                    bool(reorder_best) and adapter_info is None and not structural_collapse_only,
                ),
            )

    # Never on a fail-open (the floor alone never decides the verdict): the cost gates below still
    # judge the result, so an extract plus the floor that misses min_savings_ratio fails open under
    # the existing rule.
    if not fail_open and (fact_lines or break_lines or outcome_lines):
        line_set = set(lines)
        # Floor-only calibration: an outcome line a template fold carries as
        # its exemplar text survives preprocessing (substring retention — the
        # count attach rewrites the line, so exact membership never matches).
        # The gate's safety purpose is unaffected: the scan never protects
        # secret or injection shapes, and ``_is_trust_risk_line`` still vetoes.
        joined_lines = "\n".join(lines)
        floor_facts = [
            f for f in fact_lines
            if f[3] in line_set and not _is_trust_risk_line(f[3])
        ]
        floor_seen = {f[3] for f in floor_facts}
        floor_pool = floor_facts + [
            f for f in break_lines
            if f[3] in line_set and f[3] not in floor_seen
        ]
        floor_seen.update(f[3] for f in floor_pool)
        floor_pool += [
            f for f in outcome_lines
            if (f[3] in line_set or f[3] in joined_lines) and f[3] not in floor_seen
        ]
        if floor_pool:
            budget_chars = int(budget_ratio * len(caller_text)) if budget_ratio else None
            before_floor = compressed
            restored_source_indices: list[int] = []
            compressed = _apply_fact_floor(
                compressed=compressed, facts=floor_pool, query=query or "",  # type: ignore[arg-type]
                budget_chars=budget_chars, scored=scored, kept_ids=kept,
                min_savings_ratio=min_savings_ratio, original_text=original_text,
                adapter_info=adapter_info, non_evictable_lines=non_evictable_lines,
                restored_indices=restored_source_indices,
            )
            if (
                compressed != before_floor
                and newline_source_lines is not None
            ):
                if newline_protected_row_map is not None:
                    mapped_source_indices: list[int] = []
                    for row_index in restored_source_indices:
                        if row_index >= len(newline_protected_row_map):
                            continue
                        source_index = newline_protected_row_map[row_index]
                        if source_index is not None:
                            mapped_source_indices.append(source_index)
                    restored_source_indices = mapped_source_indices
                if newline_output_indices is not None:
                    aligned, matched = _positions_after_ordered_insert(
                        _PIN_LINE_BREAK_RE.split(before_floor),
                        newline_output_indices,
                        _PIN_LINE_BREAK_RE.split(compressed),
                    )
                    inserted_indices = _inserted_indices_in_output(
                        compressed,
                        newline_source_lines,
                        restored_source_indices,
                        [not was_matched for was_matched in matched],
                    )
                    newline_output_indices = [
                        inserted if inserted is not None else inherited
                        for inherited, inserted in zip(aligned, inserted_indices)
                    ]
                else:
                    newline_output_indices = _inserted_indices_in_output(
                        compressed,
                        newline_source_lines,
                        restored_source_indices,
                    )

    # v1.4.0 (E3): for content routed as a log, report how many level-tagged
    # error fingerprints survive. The engine keeps one exemplar per
    # fingerprint, so a loss means something upstream broke the invariant:
    # say so in the risk instead of leaving the verifier blind to it.
    log_error_retention, risk = _log_error_retention(
        compressed=compressed,
        content_type=content_type,
        fail_open=fail_open,
        risk=risk,
        text=text,
    )

    # v1.4.0 (G9): a Hermes tool wrapper ({"output": ..., "exit_code": 1, ...})
    # was reduced to its inner text above; re-emit its scalar metadata as one
    # compact JSON line so exit codes, errors and line counts survive. Only for
    # a compressed (not fail-open) result — fail-open returns the caller's
    # wrapper byte for byte. The empty-render gate still judges the payload:
    # metadata alone is not a successful extraction of the tool's output.
    body_empty = not compressed.strip()
    if tool_meta_line and not fail_open:
        compressed = tool_meta_line + compressed
        if newline_output_indices is not None:
            newline_output_indices = [None, *newline_output_indices]

    original_tokens, kept_tokens, trust_filtered, compressed, kept, fail_open, risk, savings_gate, source_pin_loss, recall, screened_preserved = _apply_cost_gates(
        adapter_info=adapter_info, caller_text=caller_text, compressed=compressed,
        fail_open=fail_open, kept=kept, min_savings_ratio=min_savings_ratio,
        original_text=original_text, recall=recall, risk=risk, savings_gate=savings_gate,
        scored=scored, source_pin_texts=source_pin_texts,
        tool_payload=tool_payload, tool_meta_line=tool_meta_line,
        tool_inner_text=tool_inner_text,
        tool_envelope_source=tool_envelope_source,
        body_empty=body_empty,
    )

    freeze_cache_saturated = False
    if decision_cache is not None and not fail_open:
        freeze_cache_saturated = _record_freeze_decisions(decision_cache, scored, kept)

    keep_ratio = kept_tokens / max(1, original_tokens)
    line_keep = _kept_line_ratio(  # type: ignore[no-untyped-call]
        kept=kept,
        lines=lines,
        scored=scored,
    )

    reasons, risk = _collect_reasons(
        adapter_info=adapter_info, ccr=ccr, degraded=degraded, fail_open=fail_open,
        freeze_cache_saturated=freeze_cache_saturated, industrial=industrial, kept=kept,
        log_error_retention=log_error_retention, risk=risk, savings_gate=savings_gate,
        scored=scored, secret_in_input=secret_in_input, source_pin_loss=source_pin_loss,
        structural_collapse_only=structural_collapse_only,
    )
    if plain_source_output and not fail_open and _uses_mixed_newlines(caller_text):
        compressed = _restore_source_line_endings(
            compressed,
            caller_text,
            newline_preferred_indices,
            newline_output_indices,
        )
    result_text, ccr_info, compressed, kept, fail_open, risk, cache_applied, line_keep = _finalize_result_text_and_ccr(
        _ccr_defer=_ccr_defer, cache_prefix=cache_prefix, caller_text=caller_text, ccr=ccr,
        ccr_dir=ccr_dir, compressed=compressed, fail_open=fail_open, kept=kept, line_keep=line_keep,
        original_text=original_text, original_tokens=original_tokens, query_as_given=query_as_given,
        risk=risk, scored=scored, secret_in_input=secret_in_input, trust_filtered=trust_filtered,
    )
    last_line = result_text.rsplit("\n", 1)[-1]
    if not fail_open and last_line.startswith("\x1e"):
        # RFC 7464 terminates every JSON text sequence record with LF,
        # including the last retained one; line rendering drops it, and
        # `jq --seq` would read a final top-level number as truncated.
        # Only synthesize a terminator the caller actually had: when the
        # source stream itself ended mid-record, appending LF would turn a
        # clipped value into an apparently complete one. That hazard covers
        # every ambiguous EOF payload — a bare number flush against EOF, a
        # decimal clipped after the point, or a partial object, string or
        # literal — while a self-delimiting value or a whitespace-terminated
        # number is provably complete and keeps its LF.
        if caller_text.endswith(("\n", "\r")):
            result_text += "\n"
        else:
            # rfind yields the same trailing record as a suffix regex in
            # linear time; the regex rescanned long non-final lines
            # quadratically.
            caller_tail = caller_text[max(caller_text.rfind("\r"), caller_text.rfind("\n")) + 1 :]
            if last_line != caller_tail or _seq_eof_payload_complete(caller_tail):
                result_text += "\n"
    if preserve_crlf_output and not fail_open:
        # Custom markers and cache framing can already carry CRLF. Convert
        # only bare LF endings; blindly prefixing every LF doubles the CR.
        result_text = re.sub(r"(?<!\r)\n", "\r\n", result_text)

    kept_tokens = estimate_tokens(result_text)
    keep_ratio = kept_tokens / max(1, original_tokens)
    savings = round((1 - keep_ratio) * 100, 2)
    policy = f"local-{content_type}"
    if fail_open:
        policy = "local-fail-open"

    # Post-compression verifier: self-check entity/keyword/critical-line
    # recall. This is diagnostic — it does NOT modify the compressed output.
    # Callers can inspect the verifier to decide whether to re-compress with
    # a different strategy or expand dropped blocks.
    verifier, risk, recall = _verify_and_adjust_risk(
        anchor_lines=anchor_lines, compressed=compressed, derived_terms=derived_terms,
        fail_open=fail_open, original_tokens=original_tokens, query=query, recall=recall, risk=risk,  # type: ignore[arg-type]
        route_hint=route_hint, structural_exit=structural_exit and not fail_open, text=text,
    )
    # 1.10.0: the confidence rests on what the objective was (never on the recall of terms the engine took from the
    # text itself, and never 1.0 from zero keys).
    basis = "none" if fail_open else _query_basis(
        caller_query, text, anchored=bool(anchor_lines), derived=bool(derived_terms),
        structural=structural_exit or structural_collapse_only or adapter_info is not None,
    )
    recall = _compute_confidence(basis=basis, compressed=compressed, fail_open=fail_open, original=text, recall=recall)
    # 1.10.0 (S5): how many protected fact lines of the original did not survive. A drop caps the
    # confidence; on an objective with no distinctive selectors each drop costs a further 0.1.
    fact_lines_dropped = _count_fact_lines_dropped(fact_lines, result_text)
    if fact_lines_dropped:
        recall = min(recall, 0.98)
        if not query_has_distinctive_selectors(caller_query):
            recall = min(recall, max(0.0, 1.0 - 0.1 * fact_lines_dropped))
    # A contradictory extract (one key surviving with two spellings) is the worst
    # outcome compression can produce — silently wrong — so it never reports
    # confidence above 0.5 regardless of what the recall measured.
    if not fail_open and _output_value_contradictions(result_text):
        recall = min(recall, 0.5)
        if "value_contradiction" not in reasons:
            reasons.append("value_contradiction")
    __cr = CompressResult(
        compressed_text=result_text,
        original_tokens=original_tokens,
        kept_tokens=kept_tokens,
        tokens_saved_pct=savings,
        policy_name=policy,
        mode=requested_mode,
        keep_ratio=keep_ratio,
        tokens_saved=original_tokens - kept_tokens,
        kept_line_ratio=round(line_keep, 4),
        cache_prefix_applied=cache_applied,
        compression_risk=risk,
        confidence=round(recall, 3),
        ccr=ccr_info,
        content_type=content_type,
        fail_open=fail_open,
        frozen_blocks=sum(1 for b in scored if b.get("frozen")),
        reasons=reasons,
        verifier=verifier,
        confidence_basis=basis,
        fact_lines_dropped=fact_lines_dropped,
        screened=bool(
            (trust_filtered and compressed != caller_text) or screened_preserved
        ),
    )

    receipt, query_hash = _build_receipt(
        adapter_info=adapter_info, anchor_lines=anchor_lines, budget_ratio=budget_ratio,
        caller_text=caller_text, citations=citations, content_hint=content_hint, degraded=degraded,
        derived_terms=derived_terms, fact_dense=fact_dense, fact_lines_dropped=fact_lines_dropped,
        fail_open=fail_open,
        industrial=industrial, kept=kept,
        log_error_retention=log_error_retention, policy=policy, query_as_given=query_as_given,
        requested_mode=requested_mode, result_text=result_text, risk=risk, savings=savings,
        scored=scored, selection=selection, strategy=strategy,
        structural_collapse_only=structural_collapse_only, verifier=verifier,
    )
    __cr.receipt = receipt

    _write_audit_log(
        fail_open=fail_open, industrial=industrial, kept=kept, log_dir=log_dir, policy=policy,
        query_hash=query_hash, risk=risk, savings=savings, scored=scored,
    )

    return __cr


def _evenly_spaced(items: list[Any], target: int) -> list[Any]:
    """Up to ``target`` items spread across the input, endpoints included."""
    count = len(items)
    if target >= count:
        return list(items)
    if target <= 0:
        return []
    if target == 1:
        return [items[0]]
    return [items[i * (count - 1) // (target - 1)] for i in range(target)]


def _huge_sample_blocks(sample: str) -> list[dict[str, Any]]:
    """Blocks the recursive pass will segment for ``sample`` (0/1 line-based record shapes included)."""
    measured = strip_ansi(sample) if "\x1b" in sample else sample
    measured = _norm_newlines(measured)
    return _segment_blocks_memo(tuple(measured.split("\n")))  # type: ignore[arg-type]


def _huge_error_base_line(sample: str, head: str, errs: list[str]) -> int:
    """Zero-based line index of the first middle error inside ``sample``."""
    if not errs:
        return 0
    prefix = len(head) + len("\n[...]\n") if head else 0
    return sample[:prefix].count("\n")


def _thin_errors_by_block_coverage(
    errs: list[str], blocks: list[dict[str, Any]], base_line: int, blocks_to_keep: int,
) -> list[str]:
    """Keep whole error-carrying blocks, spread first-to-last.

    Block selection is atomic in the recursive pass. Removing single rows evenly
    from a ten-row block can leave every block alive; removing whole blocks is
    the least thinning that reliably reduces the measured block count."""
    if not errs:
        return list(errs)
    error_end = base_line + len(errs) - 1
    spans: list[tuple[int, int]] = []
    for block in blocks:
        start = max(int(block["start"]), base_line)
        end = min(int(block["end"]), error_end)
        if start <= end:
            spans.append((start - base_line, end - base_line))
    if blocks_to_keep >= len(spans):
        return list(errs)
    if blocks_to_keep <= 0:
        return []
    keep = [False] * len(errs)
    for start, end in _evenly_spaced(spans, blocks_to_keep):
        for index in range(start, end + 1):
            keep[index] = True
    return [line for index, line in enumerate(errs) if keep[index]]


def _scaled_huge_line_removal(line_count: int, block_count: int, over_blocks: int) -> int:
    """Estimate complete rows needed for ``over_blocks`` from the measured density."""
    if over_blocks <= 0:
        return 0
    if block_count <= 0:
        return over_blocks + 1
    density = max(1, math.ceil(line_count / block_count))
    return over_blocks * density + 1


def _join_huge_sample(head: str, errs: list[str], tail: str) -> str:
    mid = "\n".join(errs)
    return "\n[...]\n".join(part for part in (head, mid, tail) if part)


def _lf_lines_keepends(text: str) -> list[str]:
    """``text`` split only at LF, with each newline retained on its line."""
    parts = text.split("\n")
    lines = [part + "\n" for part in parts[:-1]]
    if parts[-1]:
        lines.append(parts[-1])
    return lines


def _first_nonblank_index(lines: list[str]) -> int:
    for index, line in enumerate(lines):
        if strip_ansi(line).strip():
            return index
    return 0


def _last_nonblank_index(lines: list[str]) -> int:
    for index in range(len(lines) - 1, -1, -1):
        if strip_ansi(lines[index]).strip():
            return index
    return max(0, len(lines) - 1)


def _trim_huge_edges(head: str, tail: str, lines_to_remove: int) -> tuple[str, str]:
    """Remove complete lines roughly evenly from the inner ends of both edges.

    Splitting only at LF matches the recursive pass's line model; joining the
    keepends pieces keeps each surviving edge byte-exact, including CRLF input.
    The head stays a prefix and the tail a suffix."""
    head_lines = _lf_lines_keepends(head)
    tail_lines = _lf_lines_keepends(tail)
    remove = min(lines_to_remove, max(0, len(head_lines) + len(tail_lines) - 1))
    if remove <= 0:
        return head, tail
    # Never thin either nonempty edge away entirely. If the ceiling cannot
    # carry even one anchor row from each side, the oversized sample fails open
    # instead of silently losing the opening or closing context.
    head_capacity = max(0, len(head_lines) - (_first_nonblank_index(head_lines) + 1)) if head_lines else 0
    tail_capacity = max(0, _last_nonblank_index(tail_lines)) if tail_lines else 0
    head_remove = min(head_capacity, remove // 2)
    tail_remove = min(tail_capacity, remove - head_remove)
    head_remove = min(head_capacity, remove - tail_remove)
    head_keep = len(head_lines) - head_remove
    tail_keep = len(tail_lines) - tail_remove
    return "".join(head_lines[:head_keep]), "".join(tail_lines[len(tail_lines) - tail_keep:])


def _trim_huge_edges_by_counts(
    head: str, tail: str, head_remove: int, tail_remove: int,
) -> tuple[str, str]:
    head_lines = _lf_lines_keepends(head)
    tail_lines = _lf_lines_keepends(tail)
    # Never thin either nonempty edge away entirely; an impossible ceiling
    # fails open rather than silently losing the opening or closing context.
    head_capacity = max(0, len(head_lines) - (_first_nonblank_index(head_lines) + 1)) if head_lines else 0
    tail_capacity = max(0, _last_nonblank_index(tail_lines)) if tail_lines else 0
    head_remove = min(head_capacity, max(0, head_remove))
    tail_remove = min(tail_capacity, max(0, tail_remove))
    head_keep = len(head_lines) - head_remove
    tail_keep = len(tail_lines) - tail_remove
    return "".join(head_lines[:head_keep]), "".join(tail_lines[len(tail_lines) - tail_keep:])


def _edge_block_costs(
    blocks: list[dict[str, Any]], start_line: int, end_line: int, *, inner_end: bool,
    anchor_line: int | None = None,
) -> list[int]:
    """Cumulative row costs for removing complete blocks from one edge's inner end."""
    costs: list[int] = []
    ordered = reversed(blocks) if inner_end else iter(blocks)
    for block in ordered:
        start = int(block["start"])
        end = int(block["end"])
        if start < start_line or end > end_line:
            continue
        if anchor_line is not None and start <= anchor_line <= end:
            continue
        if inner_end:
            cost = end_line - start + 1
        else:
            cost = end - start_line + 1
        if cost > 0 and (not costs or cost > costs[-1]):
            costs.append(cost)
    return costs


def _cost_for_blocks(costs: list[int], count: int) -> int:
    if count <= 0 or not costs:
        return 0
    return costs[min(count, len(costs)) - 1]


def _trim_huge_edges_blockaware(
    sample: str, head: str, tail: str, blocks: list[dict[str, Any]], over_blocks: int,
) -> tuple[str, str] | None:
    """Trim complete inner edge blocks when their line spans are measurable.

    Returns ``None`` when a seam-crossing shape makes the mapping uncertain; the
    caller falls back to density-scaled complete-line trimming."""
    if over_blocks <= 0 or not (head or tail):
        return head, tail
    total_lines = _line_count(sample)
    if total_lines <= 0:
        return None
    if head:
        head_end = head.count("\n") - (1 if head.endswith("\n") else 0)
    else:
        head_end = -1
    tail_start = sample[:len(sample) - len(tail)].count("\n") if tail else 0
    if tail_start >= total_lines:
        return None
    tail_end = total_lines - 1
    head_anchor = _first_nonblank_index(_lf_lines_keepends(head)) if head else None
    tail_anchor = (
        tail_start + _last_nonblank_index(_lf_lines_keepends(tail)) if tail else None
    )
    head_costs = (
        _edge_block_costs(blocks, 0, head_end, inner_end=True, anchor_line=head_anchor) if head else []
    )
    tail_costs = (
        _edge_block_costs(blocks, tail_start, tail_end, inner_end=False, anchor_line=tail_anchor) if tail else []
    )
    if not head_costs and not tail_costs:
        return None
    head_blocks = len(head_costs)
    tail_blocks = len(tail_costs)
    total_blocks = head_blocks + tail_blocks
    head_take = min(head_blocks, over_blocks * head_blocks // total_blocks)
    tail_take = min(tail_blocks, over_blocks - head_take)
    head_take = min(head_blocks, over_blocks - tail_take)
    head_remove = _cost_for_blocks(head_costs, head_take)
    tail_remove = _cost_for_blocks(tail_costs, tail_take)
    if head_remove <= 0 and tail_remove <= 0:
        return None
    return _trim_huge_edges_by_counts(head, tail, head_remove, tail_remove)


def _line_count(text: str) -> int:
    return text.count("\n") + (1 if text else 0)


def _thin_lines_evenly(lines: list[str], max_lines: int) -> list[str]:
    """Keep an even first-to-last subset of lines, at most ``max_lines``."""
    if len(lines) <= max_lines:
        return lines
    if max_lines <= 0:
        return []
    if max_lines == 1:
        return lines[:1]
    last = len(lines) - 1
    slots = max_lines - 1
    return [lines[(index * last) // slots] for index in range(max_lines)]


def _thin_text_lines(text: str, max_lines: int, *, from_end: bool = False) -> str:
    if not text or max_lines <= 0:
        return ""
    if _line_count(text) <= max_lines:
        return text
    lines = text.split("\n")
    if len(lines) <= max_lines:
        return text
    selectable = lines
    if from_end:
        selectable = list(lines)
        while selectable and not selectable[-1]:
            selectable.pop()
    kept = selectable[-max_lines:] if from_end else selectable[:max_lines]
    return "\n".join(kept)


def _huge_sample(text: str, max_blocks: int | None = None, max_lines: int | None = None) -> str:
    """Streaming head/tail + error-line sample for inputs over ``_HUGE_CHARS`` (S7).

    One deterministic pass: fixed-size edges, every middle line matching a cheap
    marker check, thinned evenly to ``_HUGE_ERR_CHARS`` when over budget. Exact
    duplicate errors carry no extra bytes into the recursive pass. The recursive
    pass still has a block ceiling, so record-shaped samples are thinned to that
    ceiling as well; bytes alone are not enough when every short line is its own
    block. And the whole sample stays under the caller's line cap, so sampling
    cannot move a large input past one hard limit only to hit another."""
    edge = _HUGE_EDGE_CHARS
    head, tail = text[:edge], text[-edge:]
    resolved_max_lines = max_lines if max_lines is not None else IndustrialLimits().max_lines
    errs: list[str] = []
    seen_errs: set[str] = set()
    total = 0
    for line in text[edge:len(text) - edge].splitlines():
        low = line.lower()
        if (
            len(line) <= _HUGE_ERR_LINE_CHARS
            and any(mark in low for mark in _HUGE_ERR_MARKERS)
            and line not in seen_errs
        ):
            seen_errs.add(line)
            errs.append(line)
            total += len(line) + 1
    if total > _HUGE_ERR_CHARS and errs:
        step = max(1, round(total / _HUGE_ERR_CHARS))
        strided = errs[::step]
        used = sum(len(excerpt) + 1 for excerpt in strided)
        if used <= _HUGE_ERR_CHARS:
            errs = strided
        else:
            # A skewed mix can align the stride with mostly long lines. Keep that
            # stride's representative in every coverage slot — even a longest
            # allowed line fits its allowance — then pack later lines around it.
            # The anchors preserve the old coverage exactly; the packing lets
            # short errors use the rest of the byte budget.
            slots = max(1, _HUGE_ERR_CHARS // (_HUGE_ERR_LINE_CHARS + 1))
            allowance, extra = divmod(_HUGE_ERR_CHARS, slots)
            count = len(errs)
            stride = max(1, math.ceil(count / slots))
            packed: list[str] = []
            for slot, start in enumerate(range(0, count, stride)):
                local = allowance + (1 if slot < extra else 0)
                anchor = errs[start]
                packed.append(anchor)
                local -= len(anchor) + 1
                end = min(count, start + stride)
                for line in errs[start + 1:end]:
                    cost = len(line) + 1
                    if cost <= local:
                        packed.append(line)
                        local -= cost
            errs = packed
    # The recursive pass enforces the same hard line cap as any other input.
    # Errors are optional sample detail, so spend leftover lines on them after
    # the edge anchors; only when the edges themselves are too tall are they
    # thinned evenly as well. Eight reserved rows cover the seam markers with
    # slack for the surrounding empty rows.
    seam_reserve = 8
    err_line_reserve = (
        min(len(errs), max(1, resolved_max_lines // 4))
        if errs and resolved_max_lines >= 4 else 0
    )
    edge_budget = max(0, resolved_max_lines - seam_reserve - err_line_reserve)
    if _line_count(head) + _line_count(tail) > edge_budget:
        if head and tail and edge_budget < 2:
            # Too few rows remain to retain one opening and one closing anchor.
            # Leave the edges oversized so the recursive pass fails open instead
            # of silently discarding one end of the caller's log.
            pass
        else:
            if head and tail:
                head_lines = _line_count(head)
                tail_lines = _line_count(tail)
                head_budget = min(head_lines, edge_budget // 2)
                tail_budget = min(tail_lines, edge_budget - head_budget)
                head_budget = min(head_lines, edge_budget - tail_budget)
            elif head:
                head_budget, tail_budget = edge_budget, 0
            else:
                head_budget, tail_budget = 0, edge_budget
            head = _thin_text_lines(head, head_budget)
            tail = _thin_text_lines(tail, tail_budget, from_end=True)
    error_line_budget = max(
        0, resolved_max_lines - seam_reserve - _line_count(head) - _line_count(tail)
    )
    errs = _thin_lines_evenly(errs, error_line_budget)
    # Join with "[...]" (three ASCII dots), never "[…]": the unicode-ellipsis shape
    # is what the forged-marker defense rewrites, so joining with it either emitted
    # fullwidth impostor elisions or — worse — required neutralizing the sampled
    # caller text ahead of the recursive pass, which broke pin matching, CCR
    # byte-exact recovery and the recursion guard, all of which compare original
    # spelling. "[...]" matches nothing in the defense, so the sample reaches the
    # inner pass byte-exact and the joins survive it untouched.
    sample = _join_huge_sample(head, errs, tail)
    if max_blocks is None:
        max_blocks = IndustrialLimits().max_blocks
    # Blocks never outnumber lines, so the common long-line case skips the extra
    # segmentation pass. Over that count, reserve the same quarter of the block
    # budget for middle errors that the byte sampler gives them. Without the
    # reservation, dense edge records can consume the whole ceiling and erase
    # every error the middle sample was meant to carry.
    if len(sample.split("\n")) <= max_blocks:
        return sample
    # Measure the folded full sample before sacrificing edge rows. Middle
    # diagnostics can change record-shape detection and fold dense edge rows
    # below the ceiling even when the edges alone measure as separate records.
    segmented = _huge_sample_blocks(sample)
    blocks = len(segmented)
    if blocks <= max_blocks:
        return sample
    measured = _norm_newlines(strip_ansi(sample) if "\x1b" in sample else sample)
    has_bare_cr = "\r" in sample and "\r" in sample.replace("\r\n", "")
    if measured.count("\n") != sample.count("\n") or has_bare_cr:
        # A newline inside a terminal control string is not a caller row, and a
        # bare carriage return becomes a row only after normalization. Either
        # transformation can desynchronize ANSI-free block spans from raw rows,
        # even when opposite shifts cancel in the total count. Return the
        # untrimmed sample: the recursive pass measures the same visible shape
        # and either compresses it or fails open, but never miscuts rows.
        return sample
    err_reserve = min(len(errs), max(1, max_blocks // 4)) if errs and max_blocks >= 4 else 0
    # ``base_sample`` already carries the edge-joining separator. Reintroducing a
    # nonempty middle adds a second one, which is its own block in record-shaped
    # samples; reserve that row too instead of spending it from the error budget.
    middle_seam_reserve = 1 if errs else 0
    edge_budget = max(1, max_blocks - err_reserve - middle_seam_reserve)
    base_sample = _join_huge_sample(head, [], tail)
    if errs:
        base_segmented = _huge_sample_blocks(base_sample)
    else:
        # With no middle errors the base sample is the full sample byte-for-byte.
        # Reuse the measurement above: even when the segmentation memo hits,
        # rebuilding tens of thousands of dense block rows is repeated work.
        base_segmented = segmented
    base_blocks = len(base_segmented)
    for _ in range(8):
        if base_blocks <= edge_budget or (not head and not tail):
            break
        over = base_blocks - edge_budget
        trimmed = _trim_huge_edges_blockaware(base_sample, head, tail, base_segmented, over)
        if trimmed is None:
            head, tail = _trim_huge_edges(
                head, tail,
                _scaled_huge_line_removal(_line_count(base_sample), base_blocks, over),
            )
        else:
            head, tail = trimmed
        base_sample = _join_huge_sample(head, [], tail)
        base_segmented = _huge_sample_blocks(base_sample)
        base_blocks = len(base_segmented)

    # Measure the full sample before spending any error rows. In prose-like logs
    # several errors can share one block, so a one-block-per-row allowance would
    # thin rows that already fit; the reconciliation below removes only measured
    # overflow while preserving endpoint coverage.
    sample = _join_huge_sample(head, errs, tail)
    if errs:
        segmented = _huge_sample_blocks(sample)
    else:
        # The edge-only join is still identical to ``base_sample`` here, whether
        # or not the fitting loop needed to trim it.
        segmented = base_segmented
    blocks = len(segmented)
    for _ in range(8):
        over = blocks - max_blocks
        if over <= 0:
            return sample
        if not errs:
            break
        base_line = _huge_error_base_line(sample, head, errs)
        error_blocks = sum(
            1 for block in segmented
            if min(int(block["end"]), base_line + len(errs) - 1) >= max(int(block["start"]), base_line)
        )
        keep_blocks = max(1, error_blocks - over) if error_blocks else 0
        thinned = _thin_errors_by_block_coverage(errs, segmented, base_line, keep_blocks)
        if thinned == errs:
            break
        errs = thinned
        sample = _join_huge_sample(head, errs, tail)
        segmented = _huge_sample_blocks(sample)
        blocks = len(segmented)
    # Dense one-line records in either edge can exceed the ceiling even with no
    # middle errors. Shrink both edge slices toward the middle join while keeping
    # them byte-exact prefixes/suffixes of the caller's text.
    for _ in range(8):
        if blocks <= max_blocks or (not head and not tail):
            break
        over = blocks - max_blocks
        trimmed = _trim_huge_edges_blockaware(sample, head, tail, segmented, over)
        if trimmed is None:
            head, tail = _trim_huge_edges(
                head, tail,
                _scaled_huge_line_removal(_line_count(sample), blocks, over),
            )
        else:
            head, tail = trimmed
        sample = _join_huge_sample(head, errs, tail)
        segmented = _huge_sample_blocks(sample)
        blocks = len(segmented)
    return sample


def _huge_fail_open(
    full_text: str,
    mode: str,
    query_specific: bool,
    policy_name: str,
    reasons: list[str],
    *,
    confidence: float = 0.0,
    confidence_basis: str = "none",
) -> CompressResult:
    est = _estimate_tokens(full_text)
    return CompressResult(
        compressed_text=full_text, original_tokens=est, kept_tokens=est,
        tokens_saved_pct=0.0, policy_name=policy_name, mode=mode,
        keep_ratio=1.0, fail_open=True, reasons=reasons,
        confidence=confidence, confidence_basis=confidence_basis,
        query_specific=query_specific,
    )


def compress_context(
    context: str,
    query: str | Iterable[str],
    *,
    mode: str = "adaptive",
    budget_ratio: Optional[float] = None,
    ccr: bool = True,
    cache_prefix: bool = False,
    citations: bool = True,
    ccr_dir: str | Path = DEFAULT_CCR_DIR,
    decision_cache: Optional[dict[Any, Any]] = None,
    strategy: str = "extract",
    ambiguity_fail_open: bool = False,
    reorder_best: bool = False,
    semantic_tier: Any = None,
    log_dir: str | Path | None = None,
    pin_patterns: Optional[list[str]] = None,
    pin_recent: int = 0,
    min_savings_ratio: float = 0.10,
    degraded_view: bool = False,
    summary_endpoint: str | None = None,
    summary_models: Iterable[str] | str | None = None,
    summary_timeout: float | None = None,
    summary_allow_remote: bool | None = None,
    limits: IndustrialLimits | None = None,
    derive_query: bool = False,
    anchor_errors: bool = False,
    prose_brief: bool = False,
    gap_marker: Callable[..., str] | None = None,
    recursion_markers: Iterable[str] = (),
    artifact_markers: Iterable[str] = (),
    content_hint: str | None = None,
    inline_short_gaps: bool = False,
    redact_secrets: bool = False,
    selector_query: str | None = None,
    _ccr_defer: bool = False,
    _internal_sample: bool = False,
) -> CompressResult:
    if mode is not None and not isinstance(mode, str):
        raise TypeError(f"mode must be str, got {type(mode).__name__}")
    if summary_timeout is not None and (
        not isinstance(summary_timeout, (int, float))
        or isinstance(summary_timeout, bool)
        or not math.isfinite(summary_timeout)
        or summary_timeout <= 0
    ):
        raise ValueError(
            f"summary_timeout must be a positive number of seconds, got {summary_timeout!r}"
        )
    full_text = str(context or "")
    if not isinstance(query, str):
        # A scalar query (a lone int, a datetime, 0/False) is coerced, not
        # iterated — a broken iterator's mid-iteration TypeError propagates
        # instead of yielding a compaction for the iterator's repr. The
        # generator form is materialised once so the joins below and the
        # impl's union-scoring both see the same terms. Space join keeps a
        # one-word step off line-start (tool-call misdetection).
        # bytes/bytearray are iterables of ints: iterated they would score
        # digit terms ("97 98 99") that match nothing useful, so they are
        # rejected rather than coerced.
        if isinstance(query, (bytes, bytearray)):
            raise TypeError(
                f"query must be str or an iterable of str, got {type(query).__name__}"
            )
        try:
            _q_it = iter(query) if query is not None else iter(())
        except TypeError:
            query = str(query)
        else:
            query = " ".join(str(part) for part in _q_it if part)
    if isinstance(limits, dict):
        # A kwargs dict spells the same limits object — the dataclass
        # constructor rejects unknown fields and __post_init__ the values.
        limits = IndustrialLimits(**limits)
    elif limits is not None and not isinstance(limits, IndustrialLimits):
        raise TypeError(
            f"limits must be an IndustrialLimits instance or dict, got {type(limits).__name__}"
        )
    if strategy is not None and not isinstance(strategy, str):
        # Same crash family: ``(strategy or "extract").strip()`` raised
        # AttributeError on a non-str; a falsy non-str silently became
        # 'extract'.
        raise TypeError(f"strategy must be a str, got {type(strategy).__name__}")
    if budget_ratio is not None:
        if not isinstance(budget_ratio, (int, float)) or isinstance(budget_ratio, bool):
            # Fixed mode's ``float(budget_ratio)`` rejects late; adaptive recorded
            # the raw value in the receipt. Reject non-numbers up front.
            raise TypeError(
                f"budget_ratio must be a number, got {type(budget_ratio).__name__}"
            )
        try:
            ratio = float(budget_ratio)
        except OverflowError:
            # An int too big for float is out of range — the domain check's
            # own ValueError, not a bare OverflowError callers won't catch.
            ratio = float("inf")
        if not 0 < ratio <= 1:
            # Out-of-range ratios meant different things per mode: fixed
            # raised mid-pipeline, adaptive silently kept everything (≥1) or
            # nothing (≤0). The documented domain is (0, 1] on every path.
            raise ValueError(
                f"budget_ratio must be in (0, 1], got {budget_ratio!r}"
            )
    if selector_query is not None and not isinstance(selector_query, str):
        raise TypeError(
            f"selector_query must be a str, got {type(selector_query).__name__}"
        )
    if isinstance(pin_patterns, str):
        # A bare string is ONE pattern (same convention as recursion_markers),
        # not a sequence of characters to compile.
        pin_patterns = [pin_patterns]
    if not isinstance(pin_recent, int) or isinstance(pin_recent, bool) or pin_recent < 0:
        # A negative count sliced ``scored[-n:]`` and silently pinned the whole
        # document; a non-int raises TypeError deep inside _apply_pins.
        raise ValueError(f"pin_recent must be a non-negative int, got {pin_recent!r}")
    if compile_pin_patterns(pin_patterns) is None:
        tokens = estimate_tokens(full_text)
        return _with_schema_fields(CompressResult(
            compressed_text=full_text, original_tokens=tokens, kept_tokens=tokens,
            mode=mode, fail_open=True, reasons=["unsafe_pin_patterns"],
            confidence=0.0, confidence_basis="none",
        ), full_text, query, redact_secrets, selector_query)
    # the caller query's specificity feeds the S6 calibrator through every return path (result schema 4)
    caller_query = query if isinstance(query, str) else "\n".join(str(item) for item in query)
    q_specific = query_has_distinctive_selectors(caller_query)
    if len(full_text) > _HUGE_CHARS:
        if len(full_text) > _HUGE_MAX_CHARS:
            return _huge_fail_open(full_text, mode, q_specific, "huge-too-large", ["too_large"])
        if pin_patterns or pin_recent:
            # The streaming sample does not know the original's block boundaries,
            # so it cannot prove that a caller-pinned block reached the recursive
            # pass intact. Pins are a hard caller floor: preserve the original
            # rather than let the sampled pin-loss check approve a sample in
            # which the pinned block never appeared.
            return _huge_fail_open(full_text, mode, q_specific, "huge-pinned", ["huge_pinned_input"])
        sample = _huge_sample(
            full_text, max_blocks=(limits or IndustrialLimits()).max_blocks,
            max_lines=(limits or IndustrialLimits()).max_lines)
        if not any(
            row.strip() and row.strip() != "[...]"
            for row in strip_ansi(sample).splitlines()
        ):
            return _huge_fail_open(
                full_text, mode, q_specific, "huge-sample-empty",
                ["huge_sample_empty", "huge_sampled"],
            )
        res = compress_context(
            sample, query, mode=mode, budget_ratio=budget_ratio, ccr=ccr,
            cache_prefix=cache_prefix, citations=citations, ccr_dir=ccr_dir,
            decision_cache=decision_cache, strategy=strategy,
            ambiguity_fail_open=ambiguity_fail_open, reorder_best=reorder_best,
            semantic_tier=semantic_tier, log_dir=log_dir, pin_patterns=pin_patterns,
            pin_recent=pin_recent, min_savings_ratio=min_savings_ratio,
            degraded_view=degraded_view, summary_endpoint=summary_endpoint,
            summary_models=summary_models, summary_timeout=summary_timeout,
            summary_allow_remote=summary_allow_remote, limits=limits,
            derive_query=derive_query, anchor_errors=anchor_errors,
            prose_brief=prose_brief, gap_marker=gap_marker,
            recursion_markers=recursion_markers, artifact_markers=artifact_markers,
            content_hint=content_hint,
            inline_short_gaps=inline_short_gaps, redact_secrets=redact_secrets,
            selector_query=selector_query, _ccr_defer=_ccr_defer,
            _internal_sample=True,
        )
        if res.fail_open and res.screened:
            return dataclasses.replace(
                res, original_tokens=_estimate_tokens(full_text),
                confidence_basis="partial",
                confidence=min(0.5, res.confidence) if res.confidence is not None else 0.5,
                reasons=[*res.reasons, "huge_sampled"],
            )
        if res.fail_open:
            # The sampled pass declined: a fail-open's contract is that the output IS
            # the caller's input, and the sample never is — return the whole original.
            return _huge_fail_open(
                full_text, mode, q_specific, "huge-sample-declined",
                [*res.reasons, "huge_sampled"],
                confidence=min(0.5, res.confidence) if res.confidence is not None else 0.5,
                confidence_basis="partial",
            )
        return dataclasses.replace(
            res, original_tokens=_estimate_tokens(full_text),
            confidence_basis="partial",
            confidence=min(0.5, res.confidence) if res.confidence is not None else 0.5,
            reasons=[*res.reasons, "huge_sampled"],
        )
    _pin_token = _PINNED_LINES.set(frozenset())
    _pin_block_token = _PINNED_BLOCK_TEXTS.set(())
    _fact_off_token = _FACT_OFF.set(False)
    _err_token = _ERR_PROTECTED.set(())
    _out_token = _OUTCOME_PROTECTED.set(frozenset())
    _scan_token = _begin_scan_cache()
    try:
        result = _compress_context_impl(
        context, query,
        mode=mode, budget_ratio=budget_ratio, ccr=ccr, cache_prefix=cache_prefix,
        citations=citations, ccr_dir=ccr_dir, decision_cache=decision_cache, strategy=strategy,
        ambiguity_fail_open=ambiguity_fail_open, reorder_best=reorder_best,
        semantic_tier=semantic_tier, log_dir=log_dir, pin_patterns=pin_patterns,
        pin_recent=pin_recent, min_savings_ratio=min_savings_ratio, degraded_view=degraded_view,
        summary_endpoint=summary_endpoint, summary_models=summary_models,
        summary_timeout=summary_timeout, summary_allow_remote=summary_allow_remote,
        limits=limits, derive_query=derive_query, anchor_errors=anchor_errors,
        prose_brief=prose_brief, gap_marker=gap_marker, recursion_markers=recursion_markers,
        artifact_markers=artifact_markers,
        content_hint=content_hint, inline_short_gaps=inline_short_gaps,
        selector_query=selector_query, _ccr_defer=_ccr_defer,
        _internal_sample=_internal_sample,
        )
    except _StructuredAnchorDepthFailure:
        result = _structured_anchor_depth_noop_result(full_text, mode)
    finally:
        _PINNED_LINES.reset(_pin_token)
        _PINNED_BLOCK_TEXTS.reset(_pin_block_token)
        _FACT_OFF.reset(_fact_off_token)
        _ERR_PROTECTED.reset(_err_token)
        _OUTCOME_PROTECTED.reset(_out_token)
        _end_scan_cache(_scan_token)
    if redact_secrets and (not result.fail_open or getattr(result, "screened", False)):
        redacted = redact_secrets_in(result.compressed_text)
        if redacted is not result.compressed_text and redacted != result.compressed_text:
            result = replace(
                result, compressed_text=redacted, reasons=[*result.reasons, "redacted_secrets"],
            )
    out = _with_schema_fields(result, context, query, redact_secrets, selector_query)
    out.query_specific = q_specific
    return out


def _stable_key(context: str, query: str, selector_query: Any = None) -> str:
    """Same engine version, text and query: same key. Hashes, so the key leaks nothing.
    ``selector_query`` joins the hash whenever it is not ``None``."""
    digest = hashlib.sha256()
    parts = [ENGINE_VERSION, context, query]
    if selector_query is not None:
        parts.append(selector_query)
    for part in parts:
        digest.update(str(part).encode("utf-8", errors="surrogatepass"))
        digest.update(b"\x00")
    return digest.hexdigest()[:16]


def _with_schema_fields(
    result: CompressResult,
    context: str,
    query: Any,
    redact: bool = False,
    selector_query: Any = None,
) -> CompressResult:
    """Result schema 2+: ``stable_key`` and ``dropped`` (and both in the receipt, with ``confidence_basis``)."""
    try:
        text = context if isinstance(context, str) else str(context)
        q = query if isinstance(query, str) else chr(10).join(str(item) for item in query)
        # A kept line whose forged marker span was neutralized is still kept —
        # compare against the neutralized original so it is not reported dropped.
        # Normalize first, matching the order original_text is built in: a bare
        # carriage return inside a span breaks it for both sides.
        dropped = () if result.fail_open else _dropped_summary(
            _neutralize_forged_markers(_norm_newlines(text)), result.compressed_text, redact
        )
        key = _stable_key(text, q, selector_query)
    except Exception:  # a summary never costs a result
        return result
    receipt = result.receipt
    if receipt is not None:
        receipt = dict(receipt)
        receipt["dropped"] = [list(item) for item in dropped]
        receipt["confidence_basis"] = result.confidence_basis
        receipt["result_schema"] = RESULT_SCHEMA
        receipt["stable_key"] = key
    return replace(result, stable_key=key, dropped=dropped, result_schema=RESULT_SCHEMA, receipt=receipt)


compress_context.__doc__ = (_compress_context_impl.__doc__ or "") + """
    ``redact_secrets`` (1.10.0, opt-in, default False: output bytes are unchanged)
        When True, every match of the engine's own credential patterns (the ones behind
        :func:`contains_secret`) in the OUTPUT text becomes the fixed marker
        ``[tameru:redacted]``. Deterministic. It runs after the engine has decided, so it
        never changes the fail-open decision, the risk or the confidence. On a fail-open
        the original text is returned UNREDACTED (safe only because the caller already
        holds that text); a host that must never forward a credential has to check
        ``fail_open`` itself. A redacted result lists ``"redacted_secrets"`` in
        ``reasons``; counts and the receipt describe the text before redaction.

    ``gap_marker(omitted_chars, total_chars[, kind])`` (kind-aware since 1.10.0)
        A marker that declares a parameter named ``kind`` is also told what the dropped
        span is (one of ``tameru.markers.GAP_KINDS``), passed by keyword. A 2-argument
        marker is called exactly as before, and the default marker text never changes.

    ``selector_query`` (1.10.0, opt-in, default ``None``)
        The query the destructive selector pre-filters (CSV rows, flat records, JSON crush, log
        template selection) and their distinctive-selector gates read, instead of ``query``.
        Pass ``transcript.build_selector_query(...)`` — the task question without the producing
        tool call's name and arguments — so a token that only occurs in the call's arguments
        cannot decide which rows survive. Scoring, selection, and confidence still use ``query``.
        ``None`` keeps previous behaviour. When set, it also joins the ``stable_key`` hash.
    """



def error_fingerprints(text: str, *, status_rows: bool = True) -> dict[str, str]:
    """Map error fingerprint -> first exemplar line, in original order (v1.4.0).

An error line is a level-tagged ``ERROR``/``FATAL``/``CRITICAL``/``PANIC``/
``FAIL``/``FAILED``/``FAILURE`` line (uppercase tokens, case-sensitive), an
``XxxError:`` / ``Exception:`` head line, a ``Traceback (most recent call
last)`` line or a Go ``panic:`` line. Lines that report zero errors
("0 errors", "errors: 0", "failed=0") are not errors.

The fingerprint masks everything volatile (see :func:`_error_fp`), so 500
repeats of one failure share a key and the first one is the exemplar.
Deterministic and stable under compaction: for compressed text ``c`` that
kept an exemplar of every failure, ``error_fingerprints(x).keys() <=
error_fingerprints(c).keys()`` — a host can use that as a retention check.

``status_rows=False`` leaves out kubectl pod status rows and Warning event
rows (``agent_formats.is_kubectl_status_line``): hosts that size summaries
or briefs by error count use it so per-pod state does not crowd out
distinct failures."""
    from ..analysis.fingerprints import error_fingerprints as _impl
    pred = None if status_rows else is_kubectl_status_line
    return _impl(text, status_row_pred=pred)


def _register_compress_context_state() -> None:
    from ..foundation.state_registry import register as _register_state

    for name, fn, sweep in (
        ("compress_context.preprocess", _preprocess_cached, True),
        ("compress_context.brief_scan", _brief_scan_cached, True),
        ("compress_context.dup_fp", _dup_fp, True),
    ):
        _register_state(name, __name__, "lru_cache", fn.cache_clear, sweep=sweep)
    _register_state("compress_context.scored_blocks", __name__, "content_cache", _SCORED.clear)


_register_compress_context_state()

del _register_compress_context_state
