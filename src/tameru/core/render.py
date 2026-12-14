"""Render — strangler S6d relocation.

Byte-identical move from compress_context: emission of the kept block set —
span kinds, oversized-line windowing, inlined short blocks and the render
pipeline that produces the compressed text.
"""
from __future__ import annotations

import bisect
import hashlib
import re
import unicodedata
from typing import Callable, Any

from ..analysis.fingerprints import _RX_LINE_CAP
from ..analysis.terms import _extract_entities, _extract_terms
from ..foundation.gap_kind import call_gap_marker, gap_accepts_kind
from .classify import _is_frame_line
from .fingerprints import _PROGRESS_RE, _log_fingerprint
from .pins import _PIN_LINE_BREAK_RE
from .preprocess.quotes import _GUTTER_RE, _SECTION_LIKE_RE, _toml_section_scope, _toml_string_repair
from .segment import estimate_tokens
from .selection import _FRAMES_FOLDED_RE


def _span_chars(lines: list[str], lo: int, hi: int) -> int:
    """Length of ``"\\n".join(lines[lo:hi])`` without building the string."""
    if hi <= lo:
        return 0
    return sum(len(ln) for ln in lines[lo:hi]) + (hi - lo - 1)
def _inlines_short(marker: Any) -> bool:
    return bool(getattr(marker, "inline_short", False))
_SPAN_KIND_SAMPLE = 200
_PASSING_TEST_LINE_RE = re.compile(r"(?:^|[\s\[(])(?:PASSED|PASS|ok|passed)(?:$|[\s\])]|:)|^\s*[✓✔]", re.IGNORECASE)
def _span_kind(span: list[str]) -> str:
    """What a dropped span of lines is, for a kind-aware gap marker: ``frames``, ``progress``, ``tests``, ``repeats``
    (one repeated template) or ``lines``. Looks at the first ``_SPAN_KIND_SAMPLE`` non-blank lines only."""
    sample = [ln for ln in span[:_SPAN_KIND_SAMPLE * 2] if ln.strip()][:_SPAN_KIND_SAMPLE]
    if not sample:
        return "lines"
    if all(_is_frame_line(ln) or _FRAMES_FOLDED_RE.match(ln) for ln in sample):
        return "frames"
    if all(_PROGRESS_RE.match(ln.strip()) for ln in sample):
        return "progress"
    if all(_PASSING_TEST_LINE_RE.search(ln[:_RX_LINE_CAP]) for ln in sample):
        return "tests"
    if len(sample) > 1:
        prints = {_log_fingerprint(ln) for ln in sample}
        if len(prints) == 1 and None not in prints:
            return "repeats"
    return "lines"
_MAX_KEPT_LINE_CHARS = 8192
def _window_oversized_line(
    line: str,
    cap: int,
    hit_terms: tuple[str, ...],
    marker_fn: Any,
    total_chars: int,
    raw_terms: tuple[str, ...] = (),
) -> str:
    """Bound a single oversized kept line to about ``cap`` chars: keep the
    head, the tail and windows around query hits, joining the elided spans
    with the chars-omitted marker. The emitted text always STARTS with a
    prefix of the original line, so a checker reads it as a truncated input
    line, never invented text."""
    span = max(64, cap // 4)
    n = len(line)

    # Hit windows are located on the casefolded text — matching _render's
    # folded terms against 'Straße' needs 'strasse' to hit. Two folds need
    # care: 'İ'.casefold() yields 'i' + a combining dot, which would break a
    # plain 'istanbul' term, so combining marks are dropped from the folded
    # text AND every term; and non-ASCII folding can change length
    # ('ß' → 'ss'), so folded offsets are mapped back to source — but only
    # when the fold actually grew. For ASCII (the megabyte-line case)
    # offsets are identity and no per-character map is built at all.
    # NFKD first: a full-width 'ＴＥＲＭ' or a roman numeral matches the
    # plain spelling scoring already recognises, and canonical forms like
    # 'ΐ' decompose so the combining-mark strip sees them — NFKC would
    # recompose the accent and hide the match.
    low = "".join(
        c for ch in line
        for c in unicodedata.normalize("NFKD", ch.casefold())
        if not unicodedata.combining(c)
    )

    def _fold_len(ch: str) -> int:
        return sum(
            1 for c in unicodedata.normalize("NFKD", ch.casefold())
            if not unicodedata.combining(c)
        )

    # Offsets are identity only when EVERY char folds to exactly one output
    # char — len(low) == n alone is not enough: an expansion ('ß' → 'ss')
    # and a removed combining mark can cancel in total length while offsets
    # in between still drift. The check is on the INPUT: a non-ASCII line
    # can fold to pure ASCII ('é' → 'e' plus a dropped mark), which is
    # exactly the case where identity offsets land mid-character.
    need_map = len(low) != n or (
        not line.isascii() and any(_fold_len(ch) != 1 for ch in line)
    )
    if not need_map:
        def _src(folded_pos: int) -> int:
            return min(folded_pos, n - 1)
    else:
        fold_map = [0]
        for ch in line:
            fold_map.append(fold_map[-1] + _fold_len(ch))
        def _src(folded_pos: int) -> int:
            """First source index whose fold covers ``folded_pos``."""
            return bisect.bisect_right(fold_map, folded_pos) - 1

    intervals: list[list[int]] = []
    for ti, term in enumerate(hit_terms):
        t = "".join(
            c for c in unicodedata.normalize("NFKD", term.casefold())
            if not unicodedata.combining(c)
        ) if term else ""
        if not t:
            continue
        pos = 0
        while True:
            i = low.find(t, pos)
            if i < 0:
                break
            sa = _src(i)
            sb = _src(i + len(t) - 1) + 1
            intervals.append([max(0, sa - span), min(n, sb + span), ti, sa, sb])
            pos = i + len(t)
            if len(intervals) >= 8192:
                break
        if len(intervals) >= 8192:
            break
    # Merge in source order: merging per-term first and sorting after would
    # drop the earlier hit whenever the query lists a later term first, and
    # the merged-span cap must not preferentially keep one term's matches.
    intervals.sort()
    spans: list[list[int]] = []
    span_terms: list[set[int]] = []
    # The hit bounds inside each merged window: a window too big to emit is
    # clipped to an ANCHOR at its earliest still-missing hit rather than its
    # tail — trailing context must never crowd the match itself out.
    span_hits: list[list[list[int]]] = []
    for a, b, ti, ha, hb in intervals:
        if spans and a <= spans[-1][1]:
            spans[-1][1] = max(spans[-1][1], b)
            span_terms[-1].add(ti)
            span_hits[-1].append([ha, hb, ti])
        else:
            spans.append([a, b])
            span_terms.append({ti})
            span_hits.append([[ha, hb, ti]])

    # An earlier folded-only match (an accent-stripped or 'ß'→'ss' variant)
    # must not spend the emit budget ahead of a later VERBATIM hit: spans
    # holding an exact occurrence of a raw (unfolded, original-case) term
    # are preferred — kept first when the merged-span cap trims, and a
    # non-preferred span is skipped only when it would crowd a preferred
    # one out of the remaining budget.
    verbatim = tuple(t for t in (raw_terms or hit_terms) if t)
    pref = [any(t in line[a:b] for t in verbatim) for a, b in spans]
    # Case comparison slices each span BEFORE lowering: lower() can expand
    # a character ('İ' → 'i̇'), so slicing a lowered copy of the whole line
    # at source coordinates reads the wrong window.
    _seg_lows = [line[a:b].lower() for a, b in spans]
    # Match-quality tiers mirror the emit ranking: a verbatim window ('strasse'
    # for a 'strasse' query) outranks a case-only window ('STRASSE'), which
    # outranks a spelling variant ('Straße'). ``q2`` marks the top two tiers;
    # a weaker window is skipped whenever a stronger later one needs the
    # budget, and the span cap below keeps the tiers in the same order.
    q2 = [
        p or any(t.lower() in _seg_lows[i] for t in verbatim)
        for i, p in enumerate(pref)
    ]
    if len(spans) > 32:
        # Tiered trim with term coverage: within each tier, a span holding a
        # term no kept span covers yet is taken first — otherwise 32 repeats
        # of one term's windows could erase another term's only match.
        keep_set: set[int] = set()
        covered_terms: set[int] = set()

        def _want(i: int) -> bool:
            return any(ti not in covered_terms for ti in span_terms[i])

        def _take(i: int) -> None:
            keep_set.add(i)
            covered_terms.update(span_terms[i])

        for tier in (pref, q2):
            for i, ok in enumerate(tier):
                if len(keep_set) >= 32:
                    break
                if ok and i not in keep_set and _want(i):
                    _take(i)
        for i in range(len(spans)):
            if len(keep_set) >= 32:
                break
            if i not in keep_set and _want(i):
                _take(i)
        # Spare slots fill by tier too — a weaker repeat earlier in the
        # line must not take a stronger later window's slot.
        for tier in (pref, q2):
            for i, ok in enumerate(tier):
                if len(keep_set) >= 32:
                    break
                if ok and i not in keep_set:
                    _take(i)
        for i in range(len(spans)):
            if len(keep_set) >= 32:
                break
            if i not in keep_set:
                _take(i)
        keep = sorted(keep_set)
        spans = [spans[i] for i in keep]
        span_terms = [span_terms[i] for i in keep]
        span_hits = [span_hits[i] for i in keep]
        pref = [pref[i] for i in keep]
        q2 = [q2[i] for i in keep]
        _seg_lows = [_seg_lows[i] for i in keep]
    # Match quality per span: a window whose hit only surfaces through the
    # deep fold ('Straße' for 'strasse') is weaker evidence than a window
    # holding the term with just its case different ('STRASSE'). A deep-fold
    # window emitted first must not mark a term covered for a case-exact
    # window later — covered tracks the best emitted quality per term.
    # hit_terms arrive casefolded ('ß' → 'ss'): compare quality against the
    # RAW terms so 'MAẞSTRAẞE' (case-only difference) outranks 'MASSSTRASSE'
    # (spelling difference) for a 'Maßstraße' query.
    _qual_terms = raw_terms or hit_terms
    span_qual = [
        {
            ti: (2 if ti < len(_qual_terms) and _qual_terms[ti].lower() in _seg_lows[i] else 1)
            for ti in ts
        }
        for i, ts in enumerate(span_terms)
    ]
    later_pref = [0] * (len(spans) + 1)
    later_q2 = [0] * (len(spans) + 1)
    for i in range(len(spans) - 1, -1, -1):
        later_pref[i] = later_pref[i + 1] + (spans[i][1] - spans[i][0] if pref[i] else 0)
        later_q2[i] = later_q2[i + 1] + (spans[i][1] - spans[i][0] if q2[i] else 0)

    _hq: dict[tuple[int, int, int], int] = {}

    def _hit_quality(h: list[int]) -> int:
        # Quality is per HIT, not per window: an accent-folded variant
        # ('café' for 'cafe') must not inherit the exact occurrence's
        # rank, else clipping shows the variant and cuts the match.
        # Memoized: thousands of hits re-scan for every clip position.
        key = (h[0], h[1], h[2])
        q = _hq.get(key)
        if q is None:
            term = _qual_terms[h[2]] if h[2] < len(_qual_terms) else ""
            seg = line[h[0]:h[1]]
            if term and term in seg:
                q = 3
            elif term and term.lower() in seg.lower():
                q = 2
            else:
                q = 0
            _hq[key] = q
        return q

    def _clip_anchor(pos: int, b: int, room: int, hits: list[list[int]],
                     qual: dict[int, int], covered: dict[int, int]) -> int:
        """Where a clipped window begins: at the earliest hit for a
        still-missing term — covering another query term outranks match
        quality, and anchoring early keeps later hits inside the clip.
        Only hits wholly past ``pos`` count — a hit whose head the prefix
        already emitted is no fresh evidence. Match quality only breaks
        ties among repeats of already-covered terms: a verbatim hit
        outranks an earlier case variant."""
        pending = [h for h in hits if h[0] >= pos]
        # Fresh = a hit STRICTLY better than what was already emitted for
        # its term: a verbatim hit counts fresh after a folded-variant
        # emission, but a repeat at the same or weaker tier does not.
        fresh = [h for h in pending if _hit_quality(h) > covered.get(h[2], -1)]
        pool = fresh or pending or [h for h in hits if h[1] > pos]

        def _best(hs: list[list[int]]) -> int:
            """Earliest position among ``hs``'s top-quality hits, one pass."""
            bq = -1
            pos = 0
            for h in hs:
                q = _hit_quality(h)
                if q > bq or (q == bq and (bq < 0 or h[0] < pos)):
                    bq, pos = q, h[0]
            return pos

        if fresh:
            # Every still-missing term must stay reachable: per term the
            # best-quality hit anchors (verbatim beats an earlier case
            # variant), and the clip starts at the earliest of those — a
            # later exact repeat of one term may not push the anchor past
            # another term's only match.
            per_term: dict[int, list[list[int]]] = {}
            for h in fresh:
                per_term.setdefault(h[2], []).append(h)
            anchor = min(_best(hs) for hs in per_term.values())
        elif pool:
            anchor = _best(pool)
        else:
            anchor = b - room
        return max(pos, min(b - room, anchor))

    def mark(omitted: int) -> str:
        if marker_fn is not None:
            made = call_gap_marker(marker_fn, omitted, total_chars, "other")
            return str(made) if made else ""
        return f"[… {omitted} chars omitted …]"

    segs: list[str] = []
    pos = 0
    emitted = 0
    # The head always survives: an oversized line kept for structural
    # reasons still shows how it begins, and a marker may never open a line.
    # A hit window overlapping the head may extend it — but only within the
    # same ``cap`` every other segment obeys.
    head = min(span, n)
    for idx, (a, b) in enumerate(spans):
        # Only a strong-tier window may extend the head — a weaker match
        # overlapping it is emitted through the budgeted path like any
        # other — and only when the whole window fits inside ``cap``: a
        # wider window extending the head to ``cap`` would drop a hit
        # sitting past the boundary.
        if a <= head and (pref[idx] or q2[idx]) and b <= cap:
            head = min(cap, max(head, b))
    segs.append(line[:head])
    emitted = head
    pos = head
    covered: dict[int, int] = {}
    # Hits already emitted inside the head ARE covered — a term visible in
    # the prefix must not still count as missing, or its repeats anchor the
    # clip budget ahead of a term the line only shows once. Coverage is the
    # hit's own quality: a folded variant ('café' for 'cafe') shown early
    # must not displace the term's only verbatim match later.
    for idx, (_a, _b) in enumerate(spans):
        if _a >= pos:
            break
        for ha, hb, ti in span_hits[idx]:
            if hb <= pos:
                covered[ti] = max(covered.get(ti, 0), _hit_quality([ha, hb, ti]))
    for idx, (a, b) in enumerate(spans):
        if b <= pos:
            for ha, hb, ti in span_hits[idx]:
                if hb <= pos:
                    covered[ti] = max(covered.get(ti, 0), _hit_quality([ha, hb, ti]))
            continue
        a = max(a, pos)
        seg_len = b - a
        if not pref[idx]:
            # 'Fresh' means an UNCOVERED term: a window that only upgrades an
            # already-covered term's match quality ('STRASSE' after 'Straße')
            # is emitted when room allows — but ranks with the duplicates
            # whenever a still-missing term needs the same budget.
            fresh = any(_hit_quality(h) > covered.get(h[2], -1) for h in span_hits[idx])
            if not fresh:
                # A window that only repeats terms already emitted must not
                # fill the remaining budget ahead of a stronger-tier window
                # or a window holding the ONLY match for a still-missing
                # term — it is skipped, not clipped, whenever later evidence
                # needs the room. A case-only duplicate reserves only for a
                # later verbatim window; a spelling-variant duplicate
                # reserves for either.
                later_need = (later_pref if q2[idx] else later_q2)[idx + 1] + sum(
                    spans[j][1] - spans[j][0]
                    for j in range(idx + 1, len(spans))
                    if not pref[j]
                    and (q2[idx] or not q2[j])
                    and any(
                        _hit_quality(h) > covered.get(h[2], -1) for h in span_hits[j]
                    )
                )
                if later_need and emitted + seg_len + later_need > cap:
                    continue
            elif later_pref[idx + 1] and emitted + seg_len + later_pref[idx + 1] > cap:
                # Reserve the remaining budget for a later verbatim-hit
                # window — but keep this fresh hit too when trimming the
                # window's context fits it next to the reservation. The clip
                # is anchored at the earliest still-missing hit, not the
                # window tail: ``room`` smaller than the trailing context
                # would otherwise keep only context and drop the match.
                room = cap - emitted - later_pref[idx + 1]
                if room > 0:
                    clip_a = _clip_anchor(pos, b, room, span_hits[idx],
                                          span_qual[idx], covered)
                    if clip_a > pos:
                        segs.append(mark(clip_a - pos))
                    clip_b = clip_a + room
                    segs.append(line[clip_a:clip_b])
                    emitted += clip_b - clip_a
                    pos = clip_b
                    # Only hits the clip actually emitted count as covered —
                    # marking every term the merged window touched would hide a
                    # still-missing term the clip never reached.
                    for ha, hb, ti in span_hits[idx]:
                        if ha >= clip_a and hb <= clip_b:
                            covered[ti] = max(covered.get(ti, 0), _hit_quality([ha, hb, ti]))
                continue
        if emitted + seg_len > cap:
            # A window that only repeats already-covered terms never eats
            # the tail of the budget while a later window still holds a
            # still-missing term's only match — skip it whole rather than
            # clipping it and breaking before that match is reached.
            if not any(_hit_quality(h) > covered.get(h[2], -1) for h in span_hits[idx]) and any(
                any(_hit_quality(h) > covered.get(h[2], -1) for h in span_hits[j])
                for j in range(idx + 1, len(spans))
                if spans[j][1] > pos
            ):
                continue
            # A window that does not fit whole is not dropped: it fills the
            # remaining budget anchored at the earliest still-missing hit,
            # so a late query term — or an early hit inside a merged window
            # that sits before the tail — is never silently lost. ``pos``
            # lands at the clip's end so a later marker counts what the
            # clip actually omitted, not the whole window width.
            remain = cap - emitted
            if remain > 0:
                clip_a = _clip_anchor(pos, b, remain, span_hits[idx],
                                      span_qual[idx], covered)
                if clip_a > pos:
                    segs.append(mark(clip_a - pos))
                clip_b = clip_a + remain
                segs.append(line[clip_a:clip_b])
                emitted += clip_b - clip_a
                pos = clip_b
                # Only hits the clip actually emitted count as covered —
                # marking every term the merged window touched would hide a
                # still-missing term the clip never reached.
                for ha, hb, ti in span_hits[idx]:
                    if ha >= clip_a and hb <= clip_b:
                        covered[ti] = max(covered.get(ti, 0), _hit_quality([ha, hb, ti]))
            break
        # A window overlapping the kept prefix starts mid-match: nothing
        # was omitted between ``pos`` and ``a``, so no boundary marker —
        # inserting one would split the match visually.
        if a > pos:
            segs.append(mark(a - pos))
        segs.append(line[a:b])
        emitted += seg_len
        pos = b
        for ha, hb, ti in span_hits[idx]:
            covered[ti] = max(covered.get(ti, 0), _hit_quality([ha, hb, ti]))
    tail_a = max(pos, n - span)
    if emitted + (n - tail_a) <= cap and tail_a > pos:
        segs.append(mark(tail_a - pos))
        segs.append(line[tail_a:])
        pos = n
    if pos < n:
        segs.append(mark(n - pos))
    return "".join(segs)


def _render_block_order(
    blocks: list[dict[str, Any]], kept: set[int], reorder_best: bool
) -> list[dict[str, Any]]:
    """Kept blocks in the exact order ``_render`` emits them."""
    order = sorted((b for b in blocks if b["id"] in kept), key=lambda b: b["start"])
    if reorder_best and len(order) >= 3:
        # Lost-in-the-middle mitigation (LongLLMLingua / twotrim): models
        # attend hardest to window edges. Best-scoring block anchors the
        # front, second-best anchors the end, the rest stay chronological.
        ranked = sorted(order, key=lambda b: -float(b.get("score", 0.0)))
        best, second = ranked[0], ranked[1]
        rest = [b for b in order if b["id"] not in {best["id"], second["id"]}]
        order = [best, *rest, second]
        group_members: dict[Any, list[dict[str, Any]]] = {}
        for block in order:
            group = block.get("sequence_group")
            if group is not None:
                group_members.setdefault(group, []).append(block)
        grouped_order = []
        emitted_groups = set()
        for block in order:
            group = block.get("sequence_group")
            if group is None:
                grouped_order.append(block)
            elif group not in emitted_groups:
                grouped_order.extend(sorted(
                    group_members[group], key=lambda member: member["start"]
                ))
                emitted_groups.add(group)
        order = grouped_order
    return order


def _render(
    lines: list[str],
    blocks: list[dict[str, Any]],
    kept: set[int],
    citations: bool = False,
    reorder_best: bool = False,
    gap_marker: Callable[[int, int], str] | None = None,
    total_chars: int | None = None,
    content_lines: list[str] | None = None,
    query: str | None = None,
    source_indices: list[int | None] | None = None,
) -> str:
    if source_indices is not None:
        source_indices.clear()
    chronological_blocks: list[dict[str, Any]] | None = None
    block_starts: list[int] = []
    for block in blocks:
        block.pop("render_end", None)
    order = _render_block_order(blocks, kept, reorder_best)
    chronological = not (reorder_best and len(order) >= 3)
    # v1.4.0 (E8): a caller-supplied gap marker replaces EVERY gap marker
    # (citations=False only): leading, internal and trailing. It is called as
    # gap_marker(omitted_chars, total_chars) with the length of the dropped
    # span (its lines joined with "\n") and the length of the caller's input.
    # Spans of blank lines only are not content and get no marker, and one
    # dropped span yields exactly one marker however many blocks it holds.
    # gap_marker=None keeps the historical "[…]" behaviour byte for byte.
    marker_fn = gap_marker if (gap_marker is not None and not citations) else None
    total = total_chars if total_chars is not None else _span_chars(lines, 0, len(lines))
    # "Is this span blank?" is judged on the lines the scorer read: a
    # numbered-code gutter ("75|", "    75\t") makes an empty source line
    # non-empty in `lines`, and would earn a bogus marker between two
    # adjacent kept blocks.
    probe_lines = content_lines if content_lines is not None else lines
    rendered_line_positions = bytearray(len(lines))
    for rendered_block in order:
        for position in range(rendered_block["start"], rendered_block["end"] + 1):
            rendered_line_positions[position] = 1
    inline_short = _inlines_short(marker_fn) if marker_fn is not None else False
    wants_kind = marker_fn is not None and gap_accepts_kind(getattr(marker_fn, "fn", marker_fn))
    unemitted_trust_spans = tuple(
        (b["start"], b["end"]) for b in blocks
        if b.get("trust_risk") and b["id"] not in kept
    )

    # A kept line may not be unbounded: a hostile 1MB single line used to
    # pass through byte for byte and saved nothing. Bound it to
    # _MAX_KEPT_LINE_CHARS, keeping head, tail and windows around query hits.
    hit_terms: tuple[str, ...] = ()
    raw_hit_terms: tuple[str, ...] = ()
    if query:
        raw_hit_terms = tuple(
            t for t in (_extract_entities(query) + _extract_terms(query))
            # A two-char CJK/Han term carries at least as much information
            # as a three-char Latin one — the length gate must count
            # wide characters double or those terms are ignored here even
            # though scoring matched them.
            if len(t) >= 3 or (len(t) >= 2 and any(ord(c) > 0x2E7F for c in t))
        )
        hit_terms = tuple(t.casefold() for t in raw_hit_terms)

    def _bound(ln: str) -> str:
        if len(ln) <= _MAX_KEPT_LINE_CHARS:
            return ln
        return _window_oversized_line(
            ln, _MAX_KEPT_LINE_CHARS, hit_terms, marker_fn, total, raw_hit_terms
        )

    # Section structure of the input: a kept line whose enclosing header
    # was dropped would read under the wrong table, and a kept `"""` opener
    # whose closer was dropped swallows every later line as string content.
    head_text, enclosing_idx, ancestors, orig_in_string = _toml_section_scope(
        lines
    )
    orig_header_texts = set(head_text.values())
    emitted_heads: set[int] = set()

    # Emit position of each block in `order` — under a reordering
    # strategy a covering block can still be ahead of us, in which case
    # its headers must mint now, not "later".
    order_pos = {id(b2): j2 for j2, b2 in enumerate(order)}

    parts: list[str] = []

    def _append_part(text: str, source_position: int | None = None) -> None:
        parts.append(text)
        if source_indices is not None:
            source_indices.append(source_position)

    def _extend_parts(seq: list[str], positions: list[int | None] | None = None) -> None:
        parts.extend(seq)
        if source_indices is not None:
            source_indices.extend(positions if positions is not None else [None] * len(seq))

    def _will_emit(pos: int, upto: int) -> bool:
        # The header's own kept line still renders (a covered position is
        # emitted by its block, or an earlier overlapping one) — minting
        # it again would declare the section twice.
        if pos in orig_in_string:
            return False
        return any(
            b2["start"] <= pos <= b2["end"] and order_pos[id(b2)] <= upto
            for b2 in order
        )

    def _emit_scope(i: int, upto: int) -> None:
        # Emit the missing section headers a kept line needs, outermost
        # first, each once — the same repair _restored_block applies to
        # restored lines. Keyed by POSITION: two ``[[x]]`` entries share a
        # text but are distinct entries, each of which must mint. A minted
        # ``[[x]]`` is a fresh entry: always valid.
        sv = _GUTTER_RE.sub("", lines[i], count=1).strip()
        if _SECTION_LIKE_RE.match(sv):
            chain = ancestors.get(i, [])
        else:
            h_idx = enclosing_idx.get(i)
            chain = (
                ancestors.get(h_idx, []) + [h_idx] if h_idx is not None else []
            )
        for pos in chain:
            if pos in emitted_heads or _will_emit(pos, upto):
                continue
            _append_part(head_text[pos], pos)
            emitted_heads.add(pos)

    # Lines the most recent _gap inlined verbatim: an emit_prefix on the
    # next kept block must not repeat them — a duplicated `[[array]]`
    # header would mint a second TOML entry.
    inlined_gap: list[str] = []
    emitted_sequence_prefixes: dict[Any, dict[Any, Any]] = {}
    sequence_source_end = {b["id"]: b["end"] for b in blocks if b["id"] in kept}

    def _gap(lo: int, hi: int) -> list[str] | None:
        nonlocal inlined_gap
        inlined_gap = []
        if marker_fn is None:
            return None
        if not any(ln.strip() for ln in probe_lines[lo:hi]):
            return None
        span_text = "\n".join(lines[lo:hi]) if inline_short else None
        kind = _span_kind(lines[lo:hi]) if wants_kind else "lines"
        text = call_gap_marker(marker_fn, _span_chars(lines, lo, hi), total, kind)
        marker = str(text) if text is not None else ""
        if not marker:
            return None
        # 1.4.1 opt-in: only InliningGapMarker emits the dropped lines
        # verbatim when the rendered marker is not shorter than the span.
        if inline_short and span_text is not None and len(marker) >= len(span_text):
            # Inlining is a rendering convenience, not a way back across the
            # trust boundary: a screened block must stay absent even when its
            # span is shorter than the marker that replaces it.
            if any(start < hi and end >= lo for start, end in unemitted_trust_spans):
                return [marker]
            inlined_gap = lines[lo:hi]
            return inlined_gap
        return [marker]

    def _emit_gap(lo: int, hi: int, seq: list[str] | None, upto: int) -> None:
        """Append a gap marker run — or, when the gap was inlined verbatim,
        mint the enclosing scope first and mark the headers it carries,
        exactly as if the lines had flowed through the normal emit path."""
        if seq is None:
            return
        positions: list[int | None] | None = None
        if seq is inlined_gap:
            _emit_scope(lo, upto)
            positions = list(range(lo, hi))
            for i in range(lo, hi):
                rendered_line_positions[i] = 1
                if i in head_text and i not in orig_in_string:
                    emitted_heads.add(i)
        _extend_parts(seq, positions)

    prev_end = -1
    for upto, b in enumerate(order):
        if chronological and b["end"] <= prev_end:
            continue
        inlined_gap = []
        if marker_fn is not None:
            if prev_end < 0 and chronological and b["start"] > 0:
                lead = _gap(0, b["start"])
                _emit_gap(0, b["start"], lead, upto)
            elif prev_end >= 0 and b["start"] > prev_end + 1:
                between = _gap(prev_end + 1, b["start"])
                _emit_gap(prev_end + 1, b["start"], between, upto)
        elif prev_end >= 0 and b["start"] > prev_end + 1:
            if citations:
                if chronological_blocks is None:
                    chronological_blocks = sorted(blocks, key=lambda block: block["start"])
                    block_starts = [block["start"] for block in chronological_blocks]
                # ARC-style citation: name every dropped block so the model
                # knows it can recall the exact head/tail by hash later.
                # Only emit citations when they're net-positive: the stub
                # tokens must be less than the dropped block tokens they replace.
                left = bisect.bisect_right(block_starts, prev_end)
                right = bisect.bisect_left(block_starts, b["start"])
                dropped = [
                    block
                    for block in chronological_blocks[left:right]
                    if block["id"] not in kept and block["end"] < b["start"]
                ]
                gap_tokens = 0
                dropped_tokens = 0
                for d in dropped:
                    dropped_tokens += d["tokens"]
                    d_text = d.get("full_text") or d["text"]
                    if d.get("trust_risk") and not d.get("pinned"):
                        stub = _FLAGGED_BLOCK_WITHHELD
                    else:
                        head = d_text.split("\n", 1)[0][:60]
                        tail = d_text.rsplit("\n", 1)[-1][:60]
                        stub = f'[§] "{head}"…"{tail}"'
                    gap_tokens += estimate_tokens(stub)
                if gap_tokens < dropped_tokens:
                    # Citations save tokens — emit them. For long runs of
                    # consecutive dropped blocks, per-block stubs defeat
                    # the purpose (v0.6.0: 4000-block dump → 500KB of
                    # stubs). Collapse runs longer than 8 into one summary.
                    if len(dropped) > 8:
                        first = dropped[0]
                        last = dropped[-1]
                        _append_part(
                            f"[§run:{len(dropped)} blocks #{first['start']}–{last['end']} elided]"
                        )
                    else:
                        for d in dropped:
                            d_text = d.get("full_text") or d["text"]
                            digest = hashlib.sha256(d_text.encode("utf-8", errors="surrogatepass")).hexdigest()[:8]
                            if d.get("trust_risk") and not d.get("pinned"):
                                # A block dropped as a suspected injection is
                                # not quoted back into its citation stub.
                                _append_part(f"[§{digest}] (flagged block withheld)")
                                continue
                            head = d_text.split("\n", 1)[0][:60]
                            tail = d_text.rsplit("\n", 1)[-1][:60]
                            _append_part(f'[§{digest}] "{head}"…"{tail}"')
                else:
                    # Citations would add more tokens than they save — use bare gap
                    _append_part("[…]")
            else:
                _append_part("[…]")
        start, end = b["start"], b["end"]
        if chronological:
            start = max(start, prev_end + 1)
        # Structural verbatim invariant (leanctx-inspired): a kept fenced
        # code block must survive whole — extend the keep range to the
        # closing fence if it lands just outside, so agents see exact tokens.
        # A tilde fence and a numbered-code gutter ('75|```') count too —
        # either hides a real fence from a plain startswith probe. A fence
        # only closes on its own marker char at its own length or longer —
        # a `~~~` inside a ``` block is content, not a closer.
        def _fence_marker(ln: str) -> str | None:
            probe = _GUTTER_RE.sub("", ln, count=1).strip()
            m = re.match(r"(`{3,}|~{3,})", probe)
            return m.group(0) if m else None

        def _fence_closer(ln: str) -> str | None:
            # Only a line of nothing but the marker closes a fence — a
            # "```python" inside a ``` block is content with an info
            # string, not a closer (closing fences take no info string).
            probe = _GUTTER_RE.sub("", ln, count=1).strip()
            m = re.fullmatch(r"(`{3,}|~{3,})", probe)
            return m.group(0) if m else None

        def _closes(marker: str, m: str | None) -> bool:
            return m is not None and m[0] == marker[0] and len(m) >= len(marker)

        kept_text = lines[start : end + 1]
        open_marker: str | None = None
        for ln in kept_text:
            m = _fence_marker(ln)
            if open_marker is None:
                open_marker = m
            elif _closes(open_marker, _fence_closer(ln)):
                open_marker = None
        if open_marker is not None:
            j = end + 1
            while j < len(lines):
                if _closes(open_marker, _fence_closer(lines[j])):
                    end = j
                    break
                j += 1
        if end != b["end"]:
            b["render_end"] = end
        # Verbatim regions are exempt from the oversized-line window: a pinned
        # block must come back byte-for-byte (the pin gate compares exact
        # source), and rewriting text inside an intact fence presents altered
        # code as unaltered.
        # A superseded block's orphaned section header rides on the first
        # dependent as emit_prefix — rendered beside the lines that need
        # it, since a mutation of this block's text never reaches output.
        # A short gap already inlined holds the same header line — emit it
        # once: a repeated `[[array]]` header mints a second TOML entry.
        prefix_lines = list(b.get("emit_prefix") or ())
        group = b.get("sequence_group")
        if group is not None:
            emitted = emitted_sequence_prefixes.setdefault(group, {})
            for occurrence_key, prefix_line in b.get("sequence_prefix") or ():
                evidence_end = emitted.get(occurrence_key)
                if evidence_end is None and occurrence_key[0] in kept:
                    evidence_end = sequence_source_end.get(occurrence_key[0])
                context_is_contiguous = (
                    evidence_end is not None
                    and not any(
                        ln.strip() and not rendered_line_positions[position]
                        for position, ln in enumerate(
                            probe_lines[evidence_end + 1:start], evidence_end + 1
                        )
                    )
                )
                if context_is_contiguous:
                    emitted[occurrence_key] = end
                    continue
                if prefix_line not in prefix_lines:
                    prefix_lines.append(prefix_line)
                emitted[occurrence_key] = end
        if inlined_gap or prefix_lines:
            # The restored prefix (or an inlined gap) supplies the block's
            # scope — but only mark the positions whose header text was
            # actually emitted, or a missing mint gets suppressed and the
            # block lands under the wrong section.
            inlined = set(inlined_gap)
            prefix_lines = [ln for ln in prefix_lines if ln not in inlined]
            # Positions the inlined gap covers are marked exactly by
            # _emit_gap — here only the emit_prefix texts count, and a
            # prefix line stands in for the LAST same-text header of the
            # chain: an earlier same-text ``[[x]]`` is a different entry.
            emitted_texts = {ln.strip() for ln in prefix_lines}
            h_idx = enclosing_idx.get(start)
            if h_idx is not None:
                chain = ancestors.get(h_idx, []) + [h_idx]
                for pos in chain:
                    if head_text[pos] in emitted_texts and not any(
                        head_text[p2] == head_text[pos] for p2 in chain if p2 > pos
                    ):
                        emitted_heads.add(pos)
        _emit_scope(start, upto)
        for prefix_line in prefix_lines:
            prefix_pos: int | None = None
            for pos in range(start - 1, -1, -1):
                if lines[pos] == prefix_line:
                    prefix_pos = pos
                    break
            _append_part(prefix_line, prefix_pos)
        if b.get("pinned"):
            _emit_scope(start, upto)
            for i in range(start, end + 1):
                ln = lines[i]
                _append_part(ln, i)
                if i not in orig_in_string and i in head_text:
                    emitted_heads.add(i)
        else:
            in_fence: str | None = None
            for i in range(start, end + 1):
                ln = lines[i]
                m = _fence_marker(ln)
                if in_fence is not None:
                    if _closes(in_fence, _fence_closer(ln)):
                        in_fence = None
                    _append_part(ln, i)
                elif m is not None:
                    in_fence = m
                    _append_part(ln, i)
                else:
                    if i not in orig_in_string:
                        _emit_scope(i, upto)
                        if i in head_text:
                            emitted_heads.add(i)
                    _append_part(_bound(ln), i)
        prev_end = end
    if marker_fn is not None and chronological and parts and prev_end < len(lines) - 1:
        trail = _gap(prev_end + 1, len(lines))
        _emit_gap(prev_end + 1, len(lines), trail, len(order))
    parts = _toml_string_repair(parts, orig_header_texts, source_indices)
    if source_indices is not None:
        flattened: list[int | None] = []
        for part_index, (part, source_position) in enumerate(zip(parts, source_indices)):
            row_count = 1 + sum(1 for _ in _PIN_LINE_BREAK_RE.finditer(part))
            if part_index + 1 < len(parts) and part.endswith("\r"):
                # The joiner's LF completes a trailing bare CR into one CRLF
                # break rather than starting another row.
                row_count -= 1
            if source_position is None or row_count != 1:
                flattened.extend([None] * row_count)
            else:
                flattened.append(source_position)
        source_indices[:] = flattened
    return "\n".join(parts)
_FLAGGED_BLOCK_WITHHELD = "[§] (flagged block withheld)"
