"""Selection — strangler S6c relocation.

Byte-identical move from compress_context: budgeted block selection —
query-signal estimation, dependency closure, neighbour stitching, gap
reservation and the adaptive/prose/fixed selection entry points.
"""
from __future__ import annotations

import math
import re
from typing import Callable, AbstractSet, Any

from ..analysis.terms import (
    _STOP,
    _compiled_term_pattern,
    _extract_entities,
    _extract_terms,
)
from ..foundation.content_cache import _MEMO_MAX_CHARS, content_memo
from ..foundation.gap_kind import call_gap_marker
from ..foundation.text import _prose_key
from ..foundation.version import ENGINE_VERSION
from .classify import _is_collapse_only_block, _is_sink_noise
from .gates import GENERIC_WORDS, query_has_distinctive_selectors
from .preprocess.records import _looks_like_line_records
from .scoring import _HEX_ID_RE
from .segment import _TOKEN_RE, estimate_tokens


_FRAME_TAIL_RE = re.compile(r"^\s*(?:\.\.\.\s+\d+\s+(?:more|common frames omitted)\b|---\s*End of inner exception)")
_FRAMES_FOLDED_RE = re.compile(r"^\s*\.\.\. \d+ frames omitted$")
def _query_signal(blocks: list[dict[str, Any]]) -> float:
    hits = sum(1 for b in blocks if b["entity_hits"] or b["term_hits"])
    return hits / max(1, len(blocks))
def _important(blocks: list[dict[str, Any]]) -> set[int]:
    n = max(1, len(blocks))
    rare = []
    for b in blocks:
        if b.get("trust_risk"):
            continue
        if b["entity_hits"] and b["score"] >= 4:
            rare.append(b)
    ids: set[int] = set()
    for b in blocks:
        # v0.7.0: stale-error heads are handled history — not "important".
        # v1.4.0 (E3): a level-tagged log error exemplar is never "stale".
        if b.get("reason") == "stale error" and not b.get("error_exemplar"):
            continue
        # v0.6.0: trust-risk blocks are never "important" — previously the
        # trace/high-score/definition passes ignored the flag, letting an
        # untrusted instruction block into the keep-set (production QA v3
        # injection finding). The rare-candidate loop above already skips.
        if b.get("trust_risk"):
            continue
        if (
            b["type"] == "trace"
            or (b["entity_hits"] and b["score"] >= 5.0)
            or (b["score"] >= 9 and (b["entity_hits"] or b["term_hits"]))
            or (b["type"] == "definition" and b["entity_hits"])
        ):
            ids.add(b["id"])
    cap = max(3, min(18, math.ceil(n * 0.22)))
    if len(ids) > cap:
        ranked = sorted((blocks[i] for i in ids), key=lambda b: (-b["score"], b["tokens"]))
        ids = {b["id"] for b in ranked[:cap]}
    return ids
_TRACE_UNIT_MAX_BLOCKS = 32  # contiguous trace blocks kept as one unit around a kept trace block
def _stitch_neighbors(blocks: list[dict[str, Any]], kept: set[int]) -> set[int]:
    by_id = {b["id"]: b for b in blocks}
    extra: set[int] = set()
    for i in list(kept):
        prev_id = i - 1
        if prev_id in by_id and by_id[prev_id]["type"] == "heading":
            extra.add(prev_id)
        nxt = i + 1
        if nxt in by_id and by_id[i]["type"] == "heading":
            extra.add(nxt)
        # A traceback is one unit: if we keep any part of a stack, keep the
        # whole stack and the log line that triggered it (error/exception).
        if by_id[i]["type"] == "trace" or i in extra and by_id[i]["type"] == "trace":
            # 1.10.0: the unit is the whole (already folded) chain: every contiguous trace block around the
            # kept one (bounded), plus the error log line that opened it.
            for step in (-1, 1):
                nb = i + step
                walked = 0
                while nb in by_id and walked < _TRACE_UNIT_MAX_BLOCKS and (
                    by_id[nb]["type"] == "trace" or _FRAME_TAIL_RE.match(by_id[nb]["text"]) is not None
                    or _FRAMES_FOLDED_RE.match(by_id[nb]["text"]) is not None
                ):
                    extra.add(nb)
                    nb += step
                    walked += 1
                if nb in by_id and by_id[nb]["type"] == "log" and re.search(
                    r"error|fail|exception|traceback", by_id[nb]["text"].lower()
                ):
                    extra.add(nb)
    # Code-block stitching: a signature line ("fn delay(...)") and its
    # indented body lines are separate blocks because each indented line
    # classifies as "definition". Keep them whole:
    #   1. kept body line -> pull in the preceding signature (dedent) line
    #   2. kept signature/definition line -> pull in the following
    #      indented definition body while it stays inside the function
    # Without this, the gold "what does this cap at?" fact (in the body)
    # can be dropped while the signature stays, or vice versa.
    for i in list(kept):
        b = by_id[i]
        if b["type"] in {"code", "definition"}:
            # Pull preceding dedent signature line if we keep a body line.
            p = i - 1
            while p in by_id and not by_id[p]["text"].strip():
                p -= 1
            if p in by_id:
                pt = by_id[p]["text"]
                indent = len(pt) - len(pt.lstrip())
                bt = b["text"]
                bindent = len(bt) - len(bt.lstrip())
                if (
                    b["type"] in {"code", "definition"}
                    and bindent > 0
                    and indent == 0
                    and pt.strip()
                ):
                    extra.add(p)
            # Pull following indented definition body lines.
            q = i + 1
            while q in by_id:
                qb = by_id[q]
                qt = qb["text"]
                if qb["type"] in {"definition", "code"} and qt.strip():
                    qindent = len(qt) - len(qt.lstrip())
                    if qindent > 0:
                        extra.add(q)
                        q += 1
                        continue
                    break
                break
    # Structural closure must never undo trust gating. Explicit caller pins
    # remain the sole opt-in override.
    return {
        bid
        for bid in kept | extra
        if not by_id[bid].get("trust_risk") or by_id[bid].get("pinned")
    }
def _block_link_terms(text: str) -> frozenset[str]:
    """Rare relation keys used only for bounded evidence-path closure.

    Perf (v1.5.0): remembered per block text (a retry of the same output
    scores the same blocks again); callers only read the result.
    """
    if type(text) is str and len(text) <= 2048:
        return _block_link_terms_cached(text)
    return frozenset(_block_link_terms_scan(text))
@content_memo("block_link_terms", max_chars=_MEMO_MAX_CHARS, version=lambda: ENGINE_VERSION)
def _block_link_terms_cached(text: str) -> frozenset[str]:
    return frozenset(_block_link_terms_scan(text))
def _block_link_terms_scan(text: str) -> set[str]:
    out = {e.casefold() for e in _extract_entities(text) if len(e) >= 3}
    for raw in _TOKEN_RE.findall(text or ""):
        term = raw.casefold().strip("؟?!.،,;:…\"'()[]")
        if len(term) < 4 or term in _STOP or term in GENERIC_WORDS:
            continue
        # v0.6.0: pure-number tokens ("1001", "2026") are timestamps/ids of
        # no linking value — every numeric log line would share one and
        # fabricate a "coherent chain" for the ambiguity guard.
        if term.isdigit():
            continue
        if _HEX_ID_RE.match(term):
            continue
        out.add(term)
    return out
def _graph_path_closure(
    blocks: list[dict[str, Any]],
    kept: set[int],
    max_hops: int = 4,
    link_terms: dict[int, AbstractSet[str]] | None = None,
) -> set[int]:
    """Keep short rare-term paths connecting already-selected evidence."""
    if len(kept) < 2 or not blocks:
        return kept
    # Perf (v0.6.0): callers that already tokenised every block (CFA runs
    # right after this in select_adaptive) pass their map to avoid a second
    # full-document regex pass.
    if link_terms is None:
        terms_by_id = {
            b["id"]: (set() if b.get("trust_risk") else _block_link_terms(b["text"]))
            for b in blocks
        }
    else:
        terms_by_id = {
            b["id"]: (set() if b.get("trust_risk") else link_terms.get(b["id"], set()))
            for b in blocks
        }
    term_ids: dict[str, list[int]] = {}
    for bid, terms in terms_by_id.items():
        for term in terms:
            term_ids.setdefault(term, []).append(bid)
    # Bridge terms must be genuinely rare. The old len//5 ceiling let a
    # term appear in up to 800 of 4000 blocks and still form edges — in
    # homogeneous dumps that turns adjacency into a dense hub graph and
    # the BFS floods (v0.6.0 perf regression). Hard-cap at 12.
    max_df = max(3, min(len(blocks) // 5, 12))
    adjacency: dict[int, set[int]] = {b["id"]: set() for b in blocks}
    for ids in term_ids.values():
        if len(ids) < 2 or len(ids) > max_df:
            continue
        for left in ids:
            adjacency[left].update(right for right in ids if right != left)
    scores = {b["id"]: float(b.get("score", 0.0)) for b in blocks}
    seeds = sorted(kept, key=lambda bid: scores.get(bid, 0.0), reverse=True)[:24]
    closed = set(kept)
    # v0.6.0 contract: bridge nodes are evidence when they EXTEND a seed's
    # evidence path (chain rescue: Moonlight→Selene→DB-77-Z hangs off the
    # query-hit block), but the total extension is bounded so hub terms in
    # homogeneous dumps cannot flood the keep-set. Nodes are admitted
    # closest-seed-distance first, up to a budget proportional to the seed
    # count; everything beyond the budget stays dropped.
    reach: dict[int, int] = {}  # node -> nearest seed BFS depth
    for src in seeds:
        queue = [(src, 0)]
        # Standard BFS: mark depth at enqueue time, but EXPAND a node when
        # it is dequeued unless an equal-or-better depth was already
        # expanded. The previous guard also skipped expansion on first
        # discovery, so chains died after one hop (v0.6.0 regression).
        expanded: set[int] = set()
        for node, depth in queue:
            if depth >= max_hops:
                continue
            d = reach.get(node)
            if d is not None and (d < depth or node in expanded):
                continue
            reach[node] = depth
            expanded.add(node)
            for nxt in adjacency.get(node, ()):
                nd = reach.get(nxt)
                if nd is None or nd > depth + 1:
                    reach[nxt] = depth + 1
                    queue.append((nxt, depth + 1))
    budget = max(8, 2 * len(seeds))
    candidates = sorted(
        ((d, n) for n, d in reach.items() if n not in closed),
        key=lambda x: (x[0], -scores.get(x[1], 0.0)),
    )
    # Bridge nodes must carry some intrinsic value — a near-zero-score
    # block that merely shares a token with a seed is noise, not evidence
    # (v0.6.0: '- ccache' style lines were flooding the keep-set).
    min_bridge_score = min(3.0, max(scores.get(s, 0.0) for s in seeds) * 0.25 if seeds else 3.0)
    for _, node in candidates[:budget]:
        if scores.get(node, 0.0) >= min_bridge_score:
            closed.add(node)
    return closed
_QUALIFIER_CUE_RE = re.compile(
    r"\b(except|exception|excluding|excluded|unless|only|not\b|no\b|never|"
    r"but\b|however|although|though|nevertheless|otherwise|without|despite|"
    r"until|provided\s+that|subject\s+to|if)\b",
    re.IGNORECASE,
)
_DEFINITION_CUE_RE = re.compile(
    r"\b(is\s+defined\s+as|refers?\s+to|stands\s+for|means|i\.e\.|namely|denotes)\b",
    re.IGNORECASE,
)
def _dependency_closure(
    blocks: list[dict[str, Any]],
    kept: set[int],
    *,
    link_terms: dict[int, AbstractSet[str]] | None = None,
    budget_tokens: int | None = None,
) -> tuple[set[int], list[int]]:
    """Sufficiency restore over typed edges (lcc graph.closure lesson).

    A dropped block that QUALIFIES or DEFINES a rare term carried by a
    kept block changes the meaning of what survives — restore it. Rare
    means document-frequency <= cap, so only genuinely linking terms form
    edges; restoration is document-ordered and capped at 8 blocks so a
    cue-dense corpus cannot flood the keep-set. Never resurrects
    trust-risk or frozen-drop blocks; supersession still runs after this
    and can evict stale restorations. ``budget_tokens`` (fixed mode)
    refuses a restoration that would overflow the caller's hard budget.
    """
    if not kept or len(blocks) < 2:
        return kept, []
    if link_terms is None:
        link_terms = {
            b["id"]: (set() if b.get("trust_risk") else _block_link_terms(b["text"]))
            for b in blocks
        }
    df: dict[str, int] = {}
    for terms in link_terms.values():
        for term in terms:
            df[term] = df.get(term, 0) + 1
    rare_cap = min(6, max(3, len(blocks) // 8))
    kept_rare = {
        term
        for bid in kept
        for term in link_terms.get(bid, ())
        if df.get(term, 0) <= rare_cap
    }
    if not kept_rare:
        return kept, []
    used = sum(b["tokens"] for b in blocks if b["id"] in kept) if budget_tokens is not None else 0
    restored: list[int] = []
    for b in blocks:  # document order -> deterministic
        if len(restored) >= 8:
            break
        bid = b["id"]
        if bid in kept or b.get("trust_risk") or b.get("freeze_decision") == "drop":
            continue
        if not (link_terms.get(bid, set()) & kept_rare):
            continue
        text = b["text"]
        if not (_QUALIFIER_CUE_RE.search(text) or _DEFINITION_CUE_RE.search(text)):
            continue
        if budget_tokens is not None and used + b["tokens"] > budget_tokens:
            continue
        restored.append(bid)
        used += b["tokens"]
    if not restored:
        return kept, []
    return kept | set(restored), restored
def _counterfactual_overlap_ambiguity(
    blocks: list[dict[str, Any]],
    kept: set[int],
    *,
    query: str,
    link_terms: dict[int, AbstractSet[str]] | None = None,
    semantic_tier: Any = None,
) -> bool:
    """Detect a high-scoring kept distractor masking a dropped answer chain.

    Fires ONLY when:
      1. A kept block scores high on query-term overlap (the "winner").
      2. Two or more dropped blocks share a *rare, non-generic* link term
         (appearing in ≤3 blocks document-wide, length ≥4, not in
         GENERIC_WORDS) AND at least one of them mentions a query content
         word as a whole word — i.e. a coherent, query-relevant chain
         was evicted.

    This intentionally does NOT fire for generic high-volume logs (git, npm)
    where shared tokens like dates, SHAs, "verbose", "docs", "commit" are
    ubiquitous and would cause false positives.
    """
    kept_with_terms = [
        b
        for b in blocks
        if b["id"] in kept
        and not b.get("trust_risk", False)
        and (b.get("term_hits") or b.get("entity_hits"))
    ]
    if not kept_with_terms:
        return False

    winner = max(
        kept_with_terms,
        key=lambda b: (
            b.get("rare_term_hits", 0)
            + b.get("entity_hits", 0)
            + b.get("term_hits", 0),
            b["score"],
        ),
    )

    content = _query_content_terms(query)
    if not content:
        return False

    # If the kept set is already large enough that the answer is likely
    # present, a single distractor cannot meaningfully mask it.  The guard
    # only fires when the kept set is small (<10% of the document) AND the
    # winner is a single high-scoring block (not a coherent multi-block
    # chain).  This targets the narrow production QA P0: one distractor block
    # outscoring a linked answer chain that was evicted.
    if len(kept) / max(1, len(blocks)) >= 0.10:
        return False

    # Precompile word-boundary patterns for each query content term.
    content_patterns = [_compiled_term_pattern(r"\b" + re.escape(t) + r"\b") for t in content]

    # The dropped chain must be scoring well (near the floor) to count as
    # a "genuinely evicted answer".  Low-scoring dropped blocks are just
    # noise, not a hidden answer.  Use 0.38× the top safe score as the
    # threshold (same floor as the main selection path).
    safe_blocks = [b for b in blocks if not b.get("trust_risk")]
    top_score = max((b["score"] for b in safe_blocks), default=0.0)
    floor = max(2.2, min(11.5, 0.38 * top_score))

    dropped = [
        b
        for b in blocks
        if b["id"] != winner["id"]
        and b["id"] not in kept
        and not b.get("trust_risk", False)
        and b["score"] >= floor
    ]
    if len(dropped) < 2:
        return False

    # Perf bound (v0.6.0): the pair scan below is O(d²) with per-pair set
    # intersections and regex searches. Cap the candidate pool to the top-
    # scoring dropped blocks — a masked answer chain lives at the top of
    # the evicted mass, never in the tail.
    if len(dropped) > 64:
        dropped = sorted(dropped, key=lambda b: -b["score"])[:64]

    if link_terms is not None:
        def _terms_of(b: dict[str, Any]) -> AbstractSet[str]:
            return set() if b.get("trust_risk") else link_terms.get(b["id"], set())
    else:
        def _terms_of(b: dict[str, Any]) -> AbstractSet[str]:
            return set() if b.get("trust_risk") else _block_link_terms(b["text"])

    max_df = 3

    # Document-wide df for the candidates' link terms, computed with a
    # cheap substring scan over pre-lowered texts instead of tokenising
    # every block (v0.6.0 perf: 4000 regex passes → ~len(cand_terms)
    # str-in checks). Substring df can overcount when a term is a
    # fragment of a longer word; that only makes the rarity gate MORE
    # conservative (term judged common → not a chain link), which is safe.
    cand_term_set: set[str] = set()
    for b in dropped:
        cand_term_set |= _terms_of(b)
    lower_texts = [b["text"].casefold() for b in blocks]
    term_df: dict[str, set[int]] = {t: set() for t in cand_term_set}
    for idx, lt in enumerate(lower_texts):
        for t in cand_term_set:
            if t in lt:
                term_df[t].add(idx)

    def _meaningful_shared(term: str) -> bool:
        """A shared link term must be rare, long enough, and not generic."""
        if len(term) < 4:
            return False
        if term in GENERIC_WORDS:
            return False
        return len(term_df.get(term, ())) <= max_df

    rare_terms_by_block: dict[int, set[str]] = {}
    for b in dropped:
        terms = _terms_of(b)
        rare = {t for t in terms if _meaningful_shared(t)}
        rare_terms_by_block[b["id"]] = rare

    # Inverted index over the candidates' rare terms: propose pairs by
    # shared term instead of scanning all pairs.
    postings: dict[str, list[int]] = {}
    for b in dropped:
        for t in rare_terms_by_block[b["id"]]:
            postings.setdefault(t, []).append(b["id"])
    candidate_pairs: list[tuple[int, int]] = []
    seen_pairs: set[tuple[int, int]] = set()
    for ids in postings.values():
        if len(ids) < 2 or len(ids) > max_df:
            continue
        for i in range(len(ids)):
            for j in range(i + 1, len(ids)):
                key = (ids[i], ids[j])
                if key not in seen_pairs:
                    seen_pairs.add(key)
                    candidate_pairs.append(key)
    by_id = {b["id"]: b for b in dropped}
    for left_id, right_id in candidate_pairs:
        left = by_id[left_id]
        right = by_id[right_id]
        left_has_content = any(p.search(left["text"].lower()) for p in content_patterns)
        if left_has_content:
            return True
        if any(p.search(right["text"].lower()) for p in content_patterns):
            return True

    # Semantic upgrade (v0.8.0): the lexical scan found no shared-term
    # chain. With a tier attached, ambiguity now means: >=2 dropped
    # candidates score within eps of the winner in embedding space —
    # i.e. paraphrase distractors that share NO vocabulary with the query.
    if semantic_tier is not None:
        try:
            tier = semantic_tier
            if not getattr(tier, "available", False):
                return False
            cands = [
                b for b in blocks
                if b["id"] != winner["id"] and b["id"] not in kept
                and not b.get("trust_risk", False)
            ]
            if len(cands) < 2:
                return False
            capped = sorted(cands, key=lambda b: -b["score"])[:32]
            _, sims = tier.score_against_query(query, [c["text"] for c in capped])
            win_sim = tier.score_against_query(query, [winner["text"]])[1][0]
            near = [c for c, sm in zip(capped, sims) if abs(sm - win_sim) < 0.05]
            return len(near) >= 2
        except Exception:  # tier failure must NEVER break compression
            return False
    return False
def select_adaptive(
    blocks: list[dict[str, Any]],
    *,
    needle_only: bool = False,
    query: str = "",
    semantic_tier: Any = None,
    out: dict[str, Any] | None = None,
) -> tuple[set[int], bool, str]:
    def _ret(kept: set[int], fail: bool, risk: str, name: str) -> tuple[set[int], bool, str]:
        if out is not None:
            out["path"] = name
        return kept, fail, risk

    if not blocks:
        return _ret(set(), True, "high", "empty")
    signal = _query_signal(blocks)
    if signal < 0.04 and max(b["score"] for b in blocks) < 3.5:
        return _ret({b["id"] for b in blocks}, True, "high", "weak-signal")
    hits = {b["id"] for b in blocks if b["entity_hits"] or b["term_hits"]}
    rare = {
        b["id"]
        for b in blocks
        if b.get("rare_term_hits") or b["entity_hits"]
    }
    # v1.4.0 (E3): one exemplar block per level-tagged log error fingerprint
    # survives every selector path (stale-error cap, floor saturation, needle).
    err_keep = {
        b["id"]
        for b in blocks
        if b.get("error_exemplar") and not b.get("trust_risk")
    }
    # Discrimination guard: when the hit set is most of the document the
    # needle found no needle — a selector matching nearly every block gave
    # no signal a tight set can be built on. Keep going and the keep-set
    # saturates into a fail-open; fall through to scored selection, which
    # picks within the same blocks under the savings bound.
    needle_use = {bid for bid in (rare or hits) if not blocks[bid].get("trust_risk")}
    if needle_only and hits and not needle_use:
        return _ret({b["id"] for b in blocks}, True, "high", "needle-all-trust")
    if needle_only and needle_use and len(needle_use) / len(blocks) <= 0.6:
        use = needle_use
        kept = set(use) | err_keep
        if not blocks[0].get("trust_risk") or blocks[0].get("pinned"):
            skip_lead = (
                _is_collapse_only_block(blocks[0])
                and not blocks[0].get("entity_hits")
                and not blocks[0].get("term_hits")
                and not blocks[0].get("pinned")
            )
            if not skip_lead:
                kept.add(blocks[0]["id"])
        if (
            not _is_sink_noise(blocks[-1]["text"])
            and not blocks[-1].get("trust_risk")
            and blocks[-1]["id"] in use
        ):
            kept.add(blocks[-1]["id"])
        # Perf (v0.6.0): tokenise once, share with the CFA guard below.
        link_terms_map = {
            b["id"]: (set() if b.get("trust_risk") else _block_link_terms(b["text"]))
            for b in blocks
        }
        kept = _graph_path_closure(blocks, kept, link_terms=link_terms_map)
        # Needle-path saturation guard: on bilingual/mirrored documents the
        # closure floods (EN/JP block pairs share bridge terms) and the
        # "needle" keep-set approaches the whole document. Cap it back to
        # the query-hit core — the needle path's contract is a tight set.
        if len(kept) > max(len(use) * 2, 16) and len(kept) / len(blocks) > 0.6:
            kept = set(use) | err_keep
            if not blocks[0].get("trust_risk") or blocks[0].get("pinned"):
                skip_lead = (
                    _is_collapse_only_block(blocks[0])
                    and not blocks[0].get("entity_hits")
                    and not blocks[0].get("term_hits")
                    and not blocks[0].get("pinned")
                )
                if not skip_lead:
                    kept.add(blocks[0]["id"])
        kept = _stitch_neighbors(blocks, kept)
        if _counterfactual_overlap_ambiguity(
            blocks, kept, query=query, link_terms=link_terms_map, semantic_tier=semantic_tier
        ):
            return _ret({b["id"] for b in blocks}, True, "high", "needle-ambiguous")
        kept, restored = _dependency_closure(blocks, kept, link_terms=link_terms_map)
        if restored and out is not None:
            out["sufficiency_restored"] = restored
        return _ret(kept, False, "low", "needle")
    important = _important(blocks)
    safe_blocks = [b for b in blocks if not b.get("trust_risk")]
    top = max((b["score"] for b in safe_blocks), default=0.0)
    # Floor: 0.38× the top score, but capped so one dominant block
    # (e.g. a head block with many query terms) doesn't evict all the
    # middle. The cap is 11.5 — high enough to keep the top blocks,
    # low enough that scattered facts with scores 8-12 survive.
    # Rate-distortion insight: lossy schemes compound under repeated
    # compaction; a single high scorer shouldn't create a cascade.
    floor = max(2.2, min(11.5, 0.38 * top))
    any_hit = any(b["entity_hits"] or b["term_hits"] for b in safe_blocks)

    def _bare_fold(b: dict[str, Any]) -> bool:
        # A folded repeat line with no query hit is boilerplate, not the answer,
        # once another block answers the query.
        return (
            any_hit
            and _is_collapse_only_block(b)
            and not b.get("entity_hits")
            and not b.get("term_hits")
            and not b.get("pinned")
        )

    kept = set(important) | err_keep
    for b in safe_blocks:
        if b["score"] >= floor and not _bare_fold(b):
            kept.add(b["id"])
    # If the query matched safe blocks but the hardcoded floor excluded every
    # one of them, refuse to emit a silent [head, tail] extract with low risk.
    if not kept and any_hit:
        return _ret({b["id"] for b in blocks}, True, "high", "floor-empty-failopen")
    # Saturation guard (v0.6.0, production QA v3 performance finding): on huge
    # homogeneous dumps every line matches a broad query, so the floor
    # keeps everything and the payload never shrinks. When the floor pass
    # keeps nearly all blocks AND the query is broad (no distinctive
    # selector), fall back to the important-set only — the ranked top of
    # the document — instead of the whole dump.
    floor_ratio = sum(b["tokens"] for b in safe_blocks if b["id"] in kept) / max(
        1, sum(b["tokens"] for b in safe_blocks)
    )
    path = "floor"
    if floor_ratio > 0.9 and len(safe_blocks) > 64 and not needle_only:
        kept = set(important) | err_keep
        path = "floor-saturated"
    # Keep the head. A trust-risk tail is not a safe recency sink.
    # Exception (leanctx old-error purge): a stale-error head is handled
    # history — citations preserve its fact; don't re-admit the dump.
    if (
        (blocks[0].get("reason") != "stale error" or len(kept) == 0)
        and (not blocks[0].get("trust_risk") or blocks[0].get("pinned"))
        and not (kept and _bare_fold(blocks[0]))
    ):
        kept.add(blocks[0]["id"])
    if (
        not _is_sink_noise(blocks[-1]["text"])
        and not blocks[-1].get("trust_risk")
        and not (kept and _bare_fold(blocks[-1]))
    ):
        kept.add(blocks[-1]["id"])
    # Perf (v0.6.0): the graph closure tokenises every block (regex-heavy).
    # When the keep-set has at most one member there is nothing to bridge,
    # and on huge weak-signal documents that is the common case — skip it.
    # Otherwise tokenise ONCE and share the map between the closure and the
    # CFA guard below (saves a second full-document regex pass).
    link_terms_map_cfa: dict[int, AbstractSet[str]] | None = None
    if len(kept) >= 2:
        link_terms_map_cfa = {
            b["id"]: (set() if b.get("trust_risk") else _block_link_terms(b["text"]))
            for b in blocks
        }
        kept = _graph_path_closure(blocks, kept, link_terms=link_terms_map_cfa)
    kept = _stitch_neighbors(blocks, kept)
    keep_ratio = sum(blocks[i]["tokens"] for i in kept) / max(1, sum(b["tokens"] for b in blocks))
    # Line dumps (git / npm): Super keeps matching records only. Priors
    # (unique SHAs, dates on every line) must not keep the whole log.
    # This check must come before the keep_ratio guard because line records
    # have a well-defined compression strategy that the generic "keep too
    # much -> fail open" escape would preempt.
    texts = [b["text"] for b in blocks]
    if _looks_like_line_records(texts):
        path = "line-records"
        kept = {
            b["id"]
            for b in blocks
            if (b["entity_hits"] or b["term_hits"]) and not b.get("trust_risk")
        }
        if not kept:
            return _ret({b["id"] for b in blocks}, True, "high", "line-records-empty")
        kept |= err_keep
        if not blocks[0].get("trust_risk") or blocks[0].get("pinned"):
            kept.add(blocks[0]["id"])
        if (
            not _is_sink_noise(blocks[-1]["text"])
            and not blocks[-1].get("trust_risk")
        ):
            kept.add(blocks[-1]["id"])
        kept = _stitch_neighbors(blocks, kept)
        keep_ratio = sum(blocks[i]["tokens"] for i in kept) / max(1, sum(b["tokens"] for b in blocks))
    if keep_ratio > 0.92 and signal < 0.12 and len(blocks) >= 8:
        # The floor/closure saturated: nearly everything scored keepable —
        # often selector-driven hits flooding a uniform table dump. When the
        # ranked core is still a tight set, it IS the compression the savings
        # bound wants; only when even the core is broad does the honest answer
        # stay fail-open. Small documents keep the old verdict — declining a
        # few-block input costs little and the full text stays truthful.
        core = set(important) | err_keep
        if (
            (blocks[0].get("reason") != "stale error" or len(core) == 0)
            and (not blocks[0].get("trust_risk") or blocks[0].get("pinned"))
        ):
            core.add(blocks[0]["id"])
        if (
            not _is_sink_noise(blocks[-1]["text"])
            and not blocks[-1].get("trust_risk")
        ):
            core.add(blocks[-1]["id"])
        core = _stitch_neighbors(blocks, core)
        core_ratio = sum(blocks[i]["tokens"] for i in core) / max(1, sum(b["tokens"] for b in blocks))
        if core and core_ratio <= 0.92:
            kept, keep_ratio, path = core, core_ratio, "saturated-core"
        else:
            return _ret({b["id"] for b in blocks}, True, "high", "saturated-failopen")
    elif keep_ratio > 0.92 and signal < 0.12:
        return _ret({b["id"] for b in blocks}, True, "high", "saturated-failopen")
    if _counterfactual_overlap_ambiguity(
        blocks, kept, query=query, link_terms=link_terms_map_cfa, semantic_tier=semantic_tier
    ):
        return _ret({b["id"] for b in blocks}, True, "high", "ambiguous-failopen")
    kept, restored = _dependency_closure(blocks, kept, link_terms=link_terms_map_cfa)
    if restored and out is not None:
        out["sufficiency_restored"] = restored
    risk = "low"
    if keep_ratio > 0.8:
        risk = "medium"
    if not important and signal < 0.1:
        # No query signal and nothing important: a guess. Retained log error
        # exemplars (E3) make it a defensible one, not a certain one.
        risk = "medium" if err_keep else "high"
    return _ret(kept, False, risk, path)
_PROSE_DATA_RE = re.compile(
    r"\d[\d,.]*\s*(?:%|％|万|萬|億|亿|元|円|원|€|\$|£|¥|[kKmM]\b|GB|MB|ms\b)"
    r"|[$€£¥]\s*\d"
    r"|\b(?!ke-)[A-Za-z]{1,8}[-_]\d{2,}\b"  # not Indonesian/Malay ordinals (minggu ke-12)
    r"|\d{4,}"
    r"|\d+\.\d+"
    r"|\b\d{1,2}[./-]\d{1,2}[./-]\d{2,4}\b"
)
_PROSE_MIN_BLOCKS = 8
def select_prose_brief(
    blocks: list[dict[str, Any]], *, out: dict[str, Any] | None = None
) -> tuple[set[int], bool, str]:
    """Keep-set for the no-query prose brief (see ``prose_brief`` in :func:`compress_context`)."""
    def _ret(kept: set[int], fail: bool, risk: str, name: str) -> tuple[set[int], bool, str]:
        if out is not None:
            out["path"] = name
        return kept, fail, risk

    all_ids = {b["id"] for b in blocks}
    if len(blocks) < _PROSE_MIN_BLOCKS:
        return _ret(all_ids, True, "high", "prose-brief-small")
    kept: set[int] = set()
    seen: set[str] = set()
    last_block = blocks[-1]
    if not last_block.get("trust_risk") or last_block.get("pinned"):
        seen.add(_prose_key(last_block["text"]))
    for pos, b in enumerate(blocks):
        if b.get("trust_risk") and not b.get("pinned"):
            continue
        if pos in (0, len(blocks) - 1) or b.get("pinned") or b.get("error_exemplar"):
            kept.add(b["id"])
            seen.add(_prose_key(b["text"]))
            continue
        key = _prose_key(b["text"])
        if key not in seen:
            seen.add(key)
            kept.add(b["id"])
        elif _PROSE_DATA_RE.search(b["text"]):
            kept.add(b["id"])
    total = sum(b["tokens"] for b in blocks) or 1
    if sum(b["tokens"] for b in blocks if b["id"] in kept) / total > 0.9:
        return _ret(all_ids, True, "high", "prose-brief-saturated")
    return _ret(kept, False, "medium", "prose-brief")
def select_fixed(
    blocks: list[dict[str, Any]],
    budget_ratio: float,
    out: dict[str, Any] | None = None,
    *,
    reserve_tokens: int = 0,
) -> tuple[set[int], bool, str]:
    if out is not None:
        out["path"] = "fixed"
    if not blocks:
        return set(), True, "high"
    total = sum(b["tokens"] for b in blocks)
    pinned_ids = {b["id"] for b in blocks if b.get("pinned")}
    if pinned_ids:
        # ARGP-style: the ratio governs compressible tokens only. Pins are
        # immovable — they must not consume the budget they outrank.
        pinned_tokens = sum(b["tokens"] for b in blocks if b["id"] in pinned_ids)
        budget = pinned_tokens + max(
            1, round(max(0, total - pinned_tokens) * budget_ratio)
        )
    else:
        budget = max(1, round(total * budget_ratio))
    if reserve_tokens > 0:
        # v1.4.0 (E8): tokens the caller's gap markers will occupy are not
        # available to content.
        budget = max(1, budget - int(reserve_tokens))
    important = _important(blocks)
    ranked = sorted(
        (b for b in blocks if not b.get("trust_risk")),
        key=lambda b: (-b["score"], b["start"]),
    )
    # v1.4.0 (E3): log error exemplars are forced into the keep-set.
    err_keep = {
        b["id"]
        for b in blocks
        if b.get("error_exemplar") and not b.get("trust_risk")
    }
    kept: set[int] = set(important) | pinned_ids | err_keep
    used = sum(b["tokens"] for b in blocks if b["id"] in kept)
    for b in ranked:
        if b["id"] in kept:
            continue
        if used >= budget and used >= max(1, budget // 2):
            # still take a high-score leftover if we have almost no query hits
            if b["score"] < 6:
                continue
        if used + b["tokens"] > budget * 1.15 and used >= budget * 0.6 and b["id"] not in important:
            continue
        kept.add(b["id"])
        used += b["tokens"]
        if used >= budget and len(kept) >= max(2, len(important)):
            break
    if not blocks[0].get("trust_risk") or blocks[0].get("pinned"):
        kept.add(blocks[0]["id"])
    if (
        not _is_sink_noise(blocks[-1]["text"])
        and (not blocks[-1].get("trust_risk") or blocks[-1].get("pinned"))
    ):
        kept.add(blocks[-1]["id"])
    kept = _stitch_neighbors(blocks, kept)
    kept, restored = _dependency_closure(blocks, kept, budget_tokens=budget)
    if restored and out is not None:
        out["sufficiency_restored"] = restored
    return kept, False, "low"
def _query_content_terms(query: str) -> set[str]:
    """Content words in the query, after generic stop-words are removed."""
    return set(_extract_terms(query))
def _gap_marker_reserve(
    lines: list[str],
    blocks: list[dict[str, Any]],
    kept: set[int],
    gap_marker: Callable[[int, int], str],
    total_chars: int,
    content_lines: list[str] | None = None,
) -> int:
    """Tokens the caller's gap markers will take for this keep-set: the number
    of dropped spans that hold content (leading, internal, trailing) times the
    size of a marker. Mirrors _render's gap rules."""
    spans = sorted((b["start"], b["end"]) for b in blocks if b["id"] in kept)
    if not spans:
        return 0
    n = len(lines)
    probe_lines = content_lines if content_lines is not None else lines

    def content(lo: int, hi: int) -> bool:
        return any(ln.strip() for ln in probe_lines[lo:hi])

    gaps = 1 if spans[0][0] > 0 and content(0, spans[0][0]) else 0
    prev_end = spans[0][1]
    for start, end in spans[1:]:
        if start > prev_end + 1 and content(prev_end + 1, start):
            gaps += 1
        prev_end = max(prev_end, end)
    if prev_end < n - 1 and content(prev_end + 1, n):
        gaps += 1
    if not gaps:
        return 0
    # One probe call sizes a marker at its widest (a span as long as the
    # whole input); callers that count gap_marker calls see exactly one extra
    # call in fixed mode, none in adaptive mode.
    sample = str(call_gap_marker(gap_marker, total_chars, total_chars, "lines") or "")
    return gaps * estimate_tokens(sample)

def _resolve_tier_lazy(tier: Any = None) -> Any:
    # C03->C03 lazy edge: compress_context owns the optional C17 semantic
    # wiring (try/except with passthrough fallback); importing it here keeps
    # core/selection inside the sanctioned DAG while preserving behavior.
    # Vendor profiles may omit tameru.semantic entirely — same passthrough
    # fallback as the shim so adaptive selection degrades to lexical.
    try:
        from ..semantic import resolve_tier
    except ImportError:
        return tier
    return resolve_tier(tier)


def _select_blocks(
    *,
    budget_ratio: Any,
    caller_text: str,
    citations: Any,
    code_hint: Any,
    content_type: Any,
    gap_marker: Any,
    lines: list[str],
    mode_norm: str,
    prose_brief: bool,
    query: str,
    score_lines: Any,
    scored: list[dict[str, Any]],
    semantic_tier: Any,
) -> tuple[set[int], bool, str, dict[str, Any]]:
    """Run the fixed-ratio or adaptive selector over the scored blocks. Returns ``(kept, fail_open, risk, selection)``; ``selection`` is the selector's own report."""
    selection: dict[str, Any] = {}
    if mode_norm == "fixed":
        ratio = 0.35 if budget_ratio is None else float(budget_ratio)
        if not (0.0 < ratio <= 1.0):
            raise ValueError(f"budget_ratio must be in (0, 1], got {ratio!r}")
        kept, fail_open, risk = select_fixed(scored, ratio, out=selection)
        if gap_marker is not None and not citations and not fail_open:
            # Marker text costs tokens too: reserve them out of the budget and
            # select once more (gap count may shift slightly; one pass is
            # enough to keep the rendered output near the requested ratio).
            reserve = _gap_marker_reserve(
                lines, scored, kept, gap_marker, len(caller_text), content_lines=score_lines
            )
            if reserve:
                kept, fail_open, risk = select_fixed(
                    scored, ratio, out=selection, reserve_tokens=reserve
                )
    else:
        if (
            prose_brief
            and not (query or "").strip()
            and content_type == "text"
            and not code_hint
        ):
            kept, fail_open, risk = select_prose_brief(scored, out=selection)
        else:
            kept, fail_open, risk = select_adaptive(
                scored,
                needle_only=query_has_distinctive_selectors(query or ""),
                query=query or "",
                semantic_tier=_resolve_tier_lazy(semantic_tier) if semantic_tier is not None else None,
                out=selection,
            )
        ratio = budget_ratio if budget_ratio is not None else 0.0
    return kept, fail_open, risk, selection
