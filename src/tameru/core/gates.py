"""Query-specificity gates for destructive preprocess.

Stdlib only. No I/O. Do not import compress_context.
"""

from __future__ import annotations

import functools as functools
from typing import Any
from ..foundation.content_cache import _QUERY_MEMO_CHARS as _QUERY_MEMO_CHARS, _engine_version, content_memo
from ..analysis.terms import (
    GENERIC_WORDS as GENERIC_WORDS,
    HAN_STOP as HAN_STOP,
    HAN_STOP_CHARS as HAN_STOP_CHARS,
    LATIN_IDENT_RE as LATIN_IDENT_RE,
    _HAN_UNIT_CAP as _HAN_UNIT_CAP,
    _HYPHEN_RE as _HYPHEN_RE,
    _UNICODE_PATTERNS as _UNICODE_PATTERNS,
    _distinctive_query_terms as _distinctive_query_terms,
    _distinctive_query_terms_cached as _distinctive_query_terms_cached,
    _unicode_pattern as _unicode_pattern,
)
import re
from dataclasses import dataclass, field

from ..foundation.unicode_profile import matching_shadow, script_of, search_units


def han_units(text: str) -> list[str]:
    from ..analysis import terms as _t
    result = _t.han_units(text)
    tvars = vars(_t)
    g = globals()
    for _n in ("NON_LATIN_RE", "HAN_RUN_RE"):
        if _n in tvars and _n not in g:
            g[_n] = tvars[_n]
    return result


def distinctive_query_terms(query: str) -> list[str]:
    from ..analysis import terms as _t
    result = _t.distinctive_query_terms(query)
    tvars = vars(_t)
    g = globals()
    for _n in ("NON_LATIN_RE", "HAN_RUN_RE"):
        if _n in tvars and _n not in g:
            g[_n] = tvars[_n]
    return result


def query_has_distinctive_selectors(query: str) -> bool:
    from ..analysis import terms as _t
    result = _t.query_has_distinctive_selectors(query)
    tvars = vars(_t)
    g = globals()
    for _n in ("NON_LATIN_RE", "HAN_RUN_RE"):
        if _n in tvars and _n not in g:
            g[_n] = tvars[_n]
    return result

def __getattr__(name: str) -> Any:
    if name in ("NON_LATIN_RE", "HAN_RUN_RE"):
        from ..analysis.terms import _unicode_pattern
        # memoize into this module's globals: the laziness contract is that
        # the compiled pattern appears in vars(contract_gates) only after
        # non-ASCII input actually forces compilation (test_package_exports).
        pattern = _unicode_pattern(name)
        globals()[name] = pattern
        return pattern
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals()) | {"NON_LATIN_RE", "HAN_RUN_RE"})


# The lookbehinds only skip start positions inside a run the same alternative
# already failed on from the run's first character (a 20 KB single-word query
# was rescanned from every position: quadratic, ~30 s); the matches are the same.









# Function words that match nearly every line of a Chinese text. A Han unit holding one of these characters, or equal
# to one of the words below (instruction filler: "tell me", "the output", "what"), is never a key.
















QUERY_BASES = ("lexical", "cross_lingual", "tool_call", "structural", "derived", "anchored", "none", "partial")
_OTHER_SCRIPTS = frozenset({"kana", "hangul", "arabic", "thai"})
_TOOL_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}")


def nonlatin_units(query: str) -> list[str]:
    """Units a query names in a script that has no spaces or its own words: Han bigrams/trigrams (never a single
    character, never a function word) and the 2+ character units of kana, hangul, Arabic and Thai."""
    units = han_units(query)
    for unit in search_units(matching_shadow(query))[:128]:
        if len(unit) < 2 or unit in units:
            continue
        representative = next((char for char in unit if char.isalnum()), unit[0])
        if script_of(representative) in _OTHER_SCRIPTS:
            units.append(unit)
    return units


@content_memo("source_blob", version=_engine_version)
def _source_blob(source: str) -> str:
    return source.casefold() if source.isascii() else matching_shadow(source)


def _looks_like_tool_call(query: str) -> bool:
    """A query that opens with a tool or command name: bare, or followed by flags, numbers and paths (no regex
    over the arguments, so a long query cannot backtrack)."""
    lines = [ln for ln in query.split(chr(10)) if ln.strip()]
    if not lines:
        return False
    first = lines[0].strip()
    if len(first) > 200:
        return False
    tokens = first.split()
    if _TOOL_NAME_RE.fullmatch(tokens[0]) is None and not first.startswith(tokens[0] + "("):
        return False
    if len(tokens) == 1:
        return len(lines) >= 2 or "(" in first
    return all(tok.startswith("-") or tok.isdigit() or any(c in tok for c in "/." + chr(92)) for tok in tokens[1:])


@dataclass(frozen=True)
class QueryProfile:
    """What a query offers the verifier. ``keys`` are the terms that occur in the source (the only ones that may
    count for or against recall), ``terms`` all distinctive terms. ``basis`` is one of ``QUERY_BASES``."""

    basis: str
    keys: tuple[str, ...] = ()
    terms: tuple[str, ...] = ()


def query_profile(
    query: str,
    source: str,
    *,
    derived: bool = False,
    anchored: bool = False,
    structural: bool = False,
    extra_terms: tuple[str, ...] | list[str] = (),
    blob: str | None = None,
) -> QueryProfile:
    """Classify what the query is worth against ``source``.

    ``lexical``       a distinctive term of the query occurs in the source;
    ``tool_call``     the same, and the query is shaped like a tool call (a name plus arguments);
    ``cross_lingual`` the query names only non-Latin units (Han, kana, hangul, Arabic, Thai) and none occurs in the
                      source: it says nothing about this text, and a verifier must not read recall into it;
    ``derived`` / ``anchored`` / ``structural``  the objective was inferred, taken from the text's own errors, or is the
                      structural fold (the caller says so; these never rest on recall of their own terms);
    ``none``          nothing in the query is in the source.
    ``blob`` is the already folded source to look in (the engine passes its trust-risk-free view).
    ``extra_terms`` are further candidate keys (the caller's entities and topic terms); they count like distinctive terms.
    Matching is on the NFKC, case-folded source, so full-width text matches ASCII terms. Never raises."""
    q = query or ""
    latin = [t for t in distinctive_query_terms(q) if not t.startswith("script:")]
    other = [u for u in nonlatin_units(q) if u not in latin]
    terms = latin + other
    terms += [t for t in (str(e).casefold() for e in extra_terms) if t and t not in terms]
    if blob is None:
        blob = _source_blob(source or "")
    keys = tuple(t for t in terms if t in blob)
    if derived:
        basis = "derived"
    elif anchored:
        basis = "anchored"
    elif keys:
        basis = "tool_call" if _looks_like_tool_call(q) else "lexical"
    elif other and not latin:
        basis = "cross_lingual"
    elif structural:
        basis = "structural"
    else:
        basis = "none"
    return QueryProfile(basis, keys, tuple(terms))

@dataclass
class SemanticContractVerdict:
    passed: bool
    answer_recall: float = 1.0
    missing_evidence: list[str] = field(default_factory=list)
    forbidden_hits: tuple[str, ...] = field(default_factory=tuple)


def evaluate_semantic_contract(text: str, spec: dict[str, Any]) -> SemanticContractVerdict:
    answers = spec.get("answers", [])
    required_evidence = spec.get("required_evidence", [])
    forbidden_distractors = spec.get("forbidden_distractors", [])

    missing_evidence = [ev for ev in required_evidence if ev not in text]
    forbidden_hits = tuple(d for d in forbidden_distractors if d in text)

    answer_hits = sum(1 for a in answers if a in text)
    answer_recall = (answer_hits / len(answers)) if answers else 1.0

    passed = (
        len(missing_evidence) == 0
        and len(forbidden_hits) == 0
        and answer_recall >= 1.0
    )
    return SemanticContractVerdict(
        passed=passed,
        answer_recall=answer_recall,
        missing_evidence=missing_evidence,
        forbidden_hits=forbidden_hits,
    )


__all__ = [name for name in dir() if not name.startswith("_")] + list(_UNICODE_PATTERNS)
