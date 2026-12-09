"""Query-term extraction and classification (C01b).

Single source for the query-term machinery: term/entity extraction with
inflection stemming, filler and stop-word tables (``FILLER_WORDS``
single-sourced here), the distinctive-selector analysis with the Han unit
machinery, and the lazily-compiled unicode patterns behind PEP 562. Moved out
of compress_context, contract_gates and format_adapters in S1b; all three
keep exact-surface shims.
"""
from __future__ import annotations

import functools
import re
from typing import Callable, cast

from ..foundation.content_cache import _QUERY_MEMO_CHARS
from ..foundation.text import _nfkc, _split_cjk_edges
from ..foundation.unicode_profile import matching_shadow, script_of, search_units


NON_LATIN_RE: re.Pattern[str]
HAN_RUN_RE: re.Pattern[str]

FILLER_WORDS = frozenset(
    {
        "continue", "thanks", "thank", "ahead", "proceed", "okay", "ok",
        "sure", "lgtm", "sounds", "good", "great", "yes", "yeah", "yep",
        "cool", "done", "again", "retry", "going", "carry", "nice",
        "perfect", "please", "alright", "fine", "thx", "yup", "go", "fix",
    }
)


_STOP = {
    "what", "how", "does", "do", "the", "is", "are", "was", "were", "why",
    "when", "where", "which", "who", "whom", "whose", "this", "that", "with",
    "into", "about", "for", "and", "or", "of", "to", "a", "an", "in", "on",
    "it", "be", "as", "by", "from", "at", "if", "not", "can", "you", "we",
    "they", "them", "their", "our", "your", "please", "tell", "give", "show",
    "explain", "summarize", "summary", "function", "return", "class", "def",
    "import", "hmm",
} | {
    # es / pt / fr / it / de / id / ms / tr / pl question and function words
    "qué", "que", "cuál", "cuándo", "dónde", "cómo", "por", "porqué", "el",
    "los", "las", "una", "del", "con", "hubo", "qual", "quando", "onde",
    "porque", "como", "uma", "com", "foi", "les", "une", "des", "quoi",
    "quand", "où", "pourquoi", "comment", "che", "cosa", "dove", "perché",
    "gli", "der", "das", "was", "wann", "warum", "wie", "und", "apa",
    "kapan", "bila", "mengapa", "kenapa", "bagaimana", "yang", "ini", "itu",
    "dengan", "untuk", "pada", "neden", "nasıl", "kiedy", "gdzie",
    "dlaczego", "jak"
}


_KANA_STOP = frozenset("のはがをにでともへやかなねよわさぞぜしてただす")


_TERM_TOKEN_RE = re.compile(
    r"[A-Za-z_\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u024F\u1E00-\u1EFF]"
    r"[A-Za-z_\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u024F\u1E00-\u1EFF0-9\u0300-\u036F]*"
    r"|\d+(?:\.\d+)?|"
    r"[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\U00020000-\U0002fa1f]|"
    r"[\u3040-\u30ff]{2,}|[\uac00-\ud7a3]{2,}|"
    r"[\u0600-\u06ff]{2,}|[\u0e00-\u0e7f]{2,}"
)


_CAMEL_RE = re.compile(r"\b[A-Z][a-z]+(?:[A-Z][a-z]+)+\b")


_PATH_RE = re.compile(r"(?<![\w.-])(?:[\w.-]{1,255}/){2,}[\w.-]{1,255}")


_DOTTED_RE = re.compile(r"\b[A-Za-z_][\w]*(?:\.[A-Za-z_][\w]*)+\b")


_QUOTED_RE = re.compile(r"[\"']([^\"']{2,64})[\"']")


_CAPS_RE = re.compile(r"\b[A-Z]{2,24}\b")


_URI_RE = re.compile(r"\b[a-z][a-z0-9+.-]{0,31}://\S+")


def _is_han_ord(o: int) -> bool:
    """Han: unified, Extension A, compatibility ideographs, Extension B and later (supplementary planes)."""
    return 0x3400 <= o <= 0x4DBF or 0x4E00 <= o <= 0x9FFF or 0xF900 <= o <= 0xFAFF or 0x20000 <= o <= 0x2FA1F


def _is_syllabic_ord(o: int) -> bool:
    """A script whose terms match by substring (no word boundaries): Han, kana, hangul, Arabic, Thai."""
    return (
        _is_han_ord(o)
        or 0x3040 <= o <= 0x30FF
        or 0xAC00 <= o <= 0xD7A3
        or 0x0600 <= o <= 0x06FF
        or 0x0E00 <= o <= 0x0E7F
    )


def _extract_terms(query: str) -> list[str]:
    if type(query) is str and len(query) <= _QUERY_MEMO_CHARS:
        return list(_extract_terms_cached(query))
    return _extract_terms_scan(query)


@functools.lru_cache(maxsize=256)
def _extract_terms_cached(query: str) -> tuple[str, ...]:
    return tuple(_extract_terms_scan(query))


def _extract_terms_scan(query: str) -> list[str]:
    terms: list[str] = []
    seen: set[str] = set()
    query = _split_cjk_edges(_nfkc(query or ""))
    for raw in _TERM_TOKEN_RE.findall(query):
        term = raw.lower().strip("؟?!.،,;:…\"'()[]")
        if not term:
            continue
        o = ord(raw[0]) if raw else 0
        if _is_han_ord(o):
            continue  # 1.10.0: Han is read as bigrams and trigrams below; a single character is never a term
        is_cjk = _is_syllabic_ord(o)
        if (len(term) <= 2 and not is_cjk) or term in _STOP or term in _KANA_STOP or term in seen:
            continue
        seen.add(term)
        terms.append(term)
    for raw in search_units(query or "")[:128]:
        term = raw.strip("؟?!.،,;:…\"'()[]")
        if not term or term in seen or term in _STOP or term in _KANA_STOP:
            continue
        representative = next((char for char in term if char.isalnum()), term[0])
        script = script_of(representative)
        if script in {"han", "kana", "hangul", "arabic"}:
            continue
        if len(term) <= 2 and script in {None, "latin", "greek", "cyrillic"}:
            continue
        seen.add(term)
        terms.append(term)
    # Hyphenated compound names in the query ("titanium-torsion-rod") are
    # single search terms too — the tokenizer splits them on "-".
    for m in re.findall(r"\b\w+(?:-\w+)+\b", query):
        m = m.lower()
        if m not in _STOP and m not in seen:
            seen.add(m)
            terms.append(m)
    # 1.10.0: Han bigrams/trigrams, minus function words (的/是/了 ...), after the Latin terms.
    for unit in han_units(query):
        if unit not in seen:
            seen.add(unit)
            terms.append(unit)
    return terms


_WEAK_NEXT_CHAT = frozenset(
    {
        "keep",
        "track",
        "every",
        "detail",
        "details",
        "next",
        "chat",
        "start",
        "work",
        "please",
        "note",
        "final",
        "begin",
    }
) | FILLER_WORDS | frozenset(
    # v1.4.0 (E6): conversational filler — a reply made only of these names
    # nothing in the document ("continue", "thanks", "go ahead", "keep going",
    # "carry on", "sounds good"). FILLER_WORDS (format_adapters.py) supplies
    # continue/thanks/thank/ahead/proceed/okay/sure/lgtm/sounds/good/great/
    # yes/yeah/yep/cool/done/again/retry/going/carry/nice/perfect/…
    {"sounds", "looks", "works"}
)


_FILLER_QUERY_WORDS = frozenset(
    _WEAK_NEXT_CHAT
    | _STOP
    | {"fix", "fixes", "do", "so", "now", "then"}
    | {
        # Filler-only: these words only make a query filler when every query word is filler; not stop words because report/resume/happened are real terms in longer queries.
        "happened", "happen", "overview", "tldr", "report", "resume",
        "resumen", "resumir", "résume", "résumé", "résumer", "rapport",
        "informe", "pasó", "ocurrió", "sucedió", "resumo", "resuma",
        "aconteceu", "ocorreu", "relatório", "riassumi", "riassunto",
        "successo", "rapporto", "ringkasan", "rangkuman", "ringkaskan",
        "terjadi", "laporan", "özetle", "özet", "oldu", "rapor", "podsumuj",
        "podsumowanie", "raport", "zusammenfassung", "passiert", "bericht",
        "le", "la", "el", "lo", "il", "de", "du", "di", "o", "a", "e", "y",
        "un", "me", "mi", "se", "ist", "est", "ce", "ne", "es", "isso",
        "esto", "ça", "qu",
        # Filler-only summary/report words for more languages (sv, nl, da, no, fi, cs, ro, hu, el, ru, uk, de, fr).
        "sammanfatta", "sammanfattning", "hände", "hänt",
        "samenvatting", "samenvatten", "vat", "samen", "gebeurd", "verslag",
        "opsummer", "opsummering", "oppsummer", "oppsummering", "sammendrag", "skete", "skjedde",
        "yhteenveto", "tiivistä", "tapahtui", "raportti",
        "shrnutí", "shrň", "shrnout", "stalo",
        "rezumat", "rezumă", "rezumați", "rezuma", "întâmplat",
        "összefoglaló", "összefoglalás", "foglald", "össze",
        "περίληψη", "σύνοψη",
        "резюме", "итог", "итоги", "кратко", "отчет", "отчёт", "резюмируй",
        "підсумок", "підсумуй", "звіт",
        "zusammenfassen", "fasse", "zusammen", "synthèse"
    }
)


def _is_filler_query(query: str) -> bool:
    """True when every word of the query is conversational filler.

    Uppercase variants count ("OK", "LGTM" would otherwise pass the
    distinctive-identifier gate as CAPS tokens). A query with any other word —
    a digit-bearing token, an identifier, a topical noun — is not filler.
    """
    words = re.findall(r"[^\W_]+", (query or "").casefold())
    return bool(words) and all(w in _FILLER_QUERY_WORDS for w in words)


def _topic_terms(query: str) -> list[str]:
    """English topic words that are not stop/generic/next-chat filler."""
    return [
        t
        for t in _extract_terms(query)
        if len(t) >= 4
        and t not in _STOP
        and t not in GENERIC_WORDS
        and t not in _WEAK_NEXT_CHAT
    ]


def _extract_entities(query: str) -> list[str]:
    if type(query) is str and len(query) <= _QUERY_MEMO_CHARS:
        return list(_extract_entities_cached(query))
    return _extract_entities_scan(query)


@functools.lru_cache(maxsize=256)
def _extract_entities_cached(query: str) -> tuple[str, ...]:
    return tuple(_extract_entities_scan(query))


def _extract_entities_scan(query: str) -> list[str]:
    found: list[str] = []
    query = _split_cjk_edges(_nfkc(query or ""))
    # Every entity shape needs a path/dot/quote delimiter or an uppercase
    # letter; lowercase prose and ordinary code need no six-regex scan.
    if query.islower() and "/" not in query and "." not in query and '"' not in query and "'" not in query:
        return found
    for rx in (_URI_RE, _PATH_RE, _DOTTED_RE, _CAMEL_RE, _QUOTED_RE, _CAPS_RE):
        for m in rx.finditer(query):
            val = m.group(1) if m.lastindex else m.group(0)
            if val and val not in found and len(val) >= 2:
                found.append(val)
    return found


_INFLECT_SUFFIXES = ("ures", "ure", "ing", "ed", "es", "s")


_INFLECT_RE_TAIL = r"(?:s|es|ed|ing|ure|ures)?"


@functools.lru_cache(maxsize=4096)
def _inflection_stem(term: str) -> str | None:
    if not (term.isascii() and term.isalpha() and len(term) >= 4):
        return None
    for suffix in _INFLECT_SUFFIXES:
        if term.endswith(suffix):
            remainder = term[:-len(suffix)]
            if len(remainder) < 4:
                continue
            if suffix == "s" and (remainder[-1] in "sui" or term.endswith("ss")):
                continue
            return remainder
    return term


@functools.lru_cache(maxsize=4096)
def _compiled_term_pattern(pattern: str) -> re.Pattern[str]:
    """Compile a term pattern once, independent of the ``re`` module cache."""
    return re.compile(pattern)


def _term_test(term: str) -> Callable[[str], bool]:
    """``lambda lower: _term_in_text(term, lower)`` with the pattern compiled once."""
    if not term:
        return lambda lower: False
    syllabic = _is_syllabic_ord(ord(term[0]))
    if syllabic or len(term) > 5:
        def base(lower: str) -> bool:
            return term in lower
    else:
        if term.isdigit():
            # Clock-shaped digit:colondigit is not a hit, but a dotted-quad
            # segment before the colon is ("127.0.0.1:8080" names the port).
            # re lookbehind must be fixed-width, so the dotted exception is
            # three alternatives: a 1-3 digit octet after the dot.
            search = _compiled_term_pattern(
                rf"(?:(?<!\d:)|(?<=\.\d:)|(?<=\.\d\d:)|(?<=\.\d\d\d:))"
                rf"\b{re.escape(term)}\b(?!:\d)"
            ).search
        elif term.isalpha():
            # Treat underscore as a boundary for short alphabetic terms
            # literal first so the regex engine can use its fast prefix scan
            search = _compiled_term_pattern(rf"{re.escape(term)}(?<![^\W_]{re.escape(term)})(?![^\W_])").search
        else:
            search = _compiled_term_pattern(rf"\b{re.escape(term)}\b").search

        def base(lower: str) -> bool:
            return search(lower) is not None
    stem = _inflection_stem(term)
    if stem is None:
        return base
    inflect = _compiled_term_pattern(rf"\b{re.escape(stem)}{_INFLECT_RE_TAIL}\b").search

    def test(lower: str) -> bool:
        return base(lower) or (stem in lower and inflect(lower) is not None)

    return test


def _term_in_text(term: str, lower: str) -> bool:
    """Substring for long / syllabic terms; word-boundary for short Latin.

    Branches mirror ``_term_test`` exactly: the two are documented and tested
    as equivalent, and the clock-time and underscore-boundary exceptions the
    compiled version learned apply here too.
    """
    if not term:
        return False
    syllabic = _is_syllabic_ord(ord(term[0]))
    if syllabic or len(term) > 5:
        base = term in lower
    else:
        if term.isdigit():
            base = re.search(
                rf"(?:(?<!\d:)|(?<=\.\d:)|(?<=\.\d\d:)|(?<=\.\d\d\d:))"
                rf"\b{re.escape(term)}\b(?!:\d)",
                lower,
            ) is not None
        elif term.isalpha():
            # Treat underscore as a boundary for short alphabetic terms
            base = re.search(rf"{re.escape(term)}(?<![^\W_]{re.escape(term)})(?![^\W_])", lower) is not None
        else:
            base = re.search(rf"\b{re.escape(term)}\b", lower) is not None
    if not base:
        stem = _inflection_stem(term)
        if stem is not None and stem in lower and re.search(rf"\b{re.escape(stem)}{_INFLECT_RE_TAIL}\b", lower):
            return True
    return base


def _query_hit_terms(query: str) -> list[str]:
    """Lowercase, deduplicated query terms worth searching lines for."""
    if not query or _is_filler_query(query):
        return []
    terms: list[str] = []
    seen: set[str] = set()
    for term in [
        t for t in distinctive_query_terms(query) if not t.startswith("script:")
    ] + _topic_terms(query):
        key = term.casefold()
        if key and key not in seen:
            seen.add(key)
            terms.append(key)
    return terms


GENERIC_WORDS = frozenset(
    {
        "what",
        "how",
        "does",
        "do",
        "the",
        "is",
        "are",
        "was",
        "were",
        "why",
        "when",
        "where",
        "which",
        "who",
        "whom",
        "whose",
        "this",
        "that",
        "with",
        "into",
        "about",
        "for",
        "and",
        "or",
        "of",
        "to",
        "a",
        "an",
        "in",
        "on",
        "it",
        "be",
        "as",
        "by",
        "from",
        "at",
        "if",
        "not",
        "can",
        "you",
        "we",
        "they",
        "them",
        "their",
        "our",
        "your",
        "please",
        "tell",
        "give",
        "show",
        "explain",
        "summarize",
        "summary",
        "function",
        "return",
        "class",
        "def",
        "import",
        "hmm",
        "cert",
        "code",
        "codes",
        "part",
        "parts",
        "item",
        "items",
        "list",
        "every",
        "catalog",
        "name",
        "names",
        "value",
        "values",
        "data",
        "info",
        "keep",
        "track",
        "detail",
        "details",
        "weather",
        "paris",
        "capital",
        "special",
    }
)


LATIN_IDENT_RE = re.compile(
    r"(?<![A-Za-z])[A-Za-z]*\d[A-Za-z0-9_-]*"
    r"|(?<![A-Za-z0-9])[A-Za-z0-9]+(?:[_./-][A-Za-z0-9]+)+"
    r"|[A-Z]{2,24}"
    r"|[A-Z][a-z]+[A-Z][A-Za-z0-9]*"
)


_UNICODE_PATTERNS = {
    "NON_LATIN_RE": (
        r"[\u00C0-\u024F\u0400-\u04FF\u0600-\u06FF\u0900-\u097F"
        r"\u0E00-\u0E7F\u3400-\u9FFF\uAC00-\uD7A3]"
    ),
    # Han: the unified block, Extension A, compatibility ideographs and the supplementary planes (Extension B and later).
    "HAN_RUN_RE": "[㐀-䶿一-鿿豈-﫿\U00020000-\U0002fa1f]+",
}


def _unicode_pattern(name: str) -> re.Pattern[str]:
    if name in globals():
        return cast(re.Pattern[str], globals()[name])
    return cast(re.Pattern[str], globals().setdefault(name, re.compile(_UNICODE_PATTERNS[name])))


_HYPHEN_RE = re.compile(r"\b\w+(?:-\w+)+\b")


HAN_STOP_CHARS = frozenset("的是了在有和与或吗呢吧啊嘛哦我你他她它们这那个把被让请帮先再就也都还又很会能要可以为么什怎哪如何否给看")


HAN_STOP = frozenset(
    {
        "什么", "为什么", "怎么", "如何", "哪里", "哪个", "是否", "可以", "能否", "告诉", "一下", "一些", "一个",
        "这个", "那个", "这些", "那些", "请问", "麻烦", "帮忙", "看看", "查看", "检查", "指出", "找出", "显示",
        "输出", "继续", "顺便", "上面", "下面", "命令", "到底", "出来",
    }
)


_HAN_UNIT_CAP = 96


def han_units(text: str) -> list[str]:
    """Bigrams and trigrams of every Han run of ``text`` (NFKC, in order, deduplicated, at most 96). A single
    character is never a unit, and a unit holding a function character (``HAN_STOP_CHARS``) or equal to a ``HAN_STOP``
    word is dropped, so 的/是/了 never count as a query key."""
    shadow = matching_shadow(text or "")
    if shadow.isascii():
        return []
    out: list[str] = []
    seen: set[str] = set()
    for run in _unicode_pattern("HAN_RUN_RE").findall(shadow):
        n = len(run)
        for i in range(n - 1):
            for width in (2, 3):
                if i + width > n:
                    continue
                unit = run[i : i + width]
                if unit in seen or unit in HAN_STOP or any(c in HAN_STOP_CHARS for c in unit):
                    continue
                seen.add(unit)
                out.append(unit)
                if len(out) >= _HAN_UNIT_CAP:
                    return out
    return out


def distinctive_query_terms(query: str) -> list[str]:
    """Return first-seen distinctive selectors; empty if the query is generic."""
    # Perf (v1.5.0): memoized for the short, repeatedly asked query string; a
    # fresh list is returned each time.
    if type(query) is str and len(query) <= _QUERY_MEMO_CHARS:
        return list(_distinctive_query_terms_cached(query))
    return _distinctive_query_terms(query)


@functools.lru_cache(maxsize=256)
def _distinctive_query_terms_cached(query: str) -> tuple[str, ...]:
    return tuple(_distinctive_query_terms(query))


def _distinctive_query_terms(query: str) -> list[str]:
    if not query or not str(query).strip():
        return []
    raw_text = str(query)
    text = matching_shadow(raw_text)
    seen: set[str] = set()
    out: list[str] = []

    def _add(raw: str) -> None:
        key = raw.casefold()
        if key in GENERIC_WORDS or len(key) < 2 or key in seen:
            return
        seen.add(key)
        out.append(key)

    for m in LATIN_IDENT_RE.findall(raw_text):
        _add(m)
    for m in _HYPHEN_RE.findall(text):
        if len(m) >= 3:
            _add(m)
    for unit in search_units(text)[:128]:
        representative = next((char for char in unit if char.isalnum()), unit[0])
        script = script_of(representative)
        if (
            script not in {"han", "kana", "hangul", "arabic", "thai", "latin"}
            and any(ord(char) > 127 for char in unit)
            and len(unit) >= 2
        ):
            _add(unit)
    nl = None if text.isascii() else _unicode_pattern("NON_LATIN_RE").search(text)
    if nl:
        sentinel = f"script:{nl.group(0)}"
        if sentinel not in seen:
            seen.add(sentinel)
            out.append(sentinel)
    return out


def query_has_distinctive_selectors(query: str) -> bool:
    """True when the query names something specific enough to crush on."""
    return bool(distinctive_query_terms(query))


def __getattr__(name: str) -> re.Pattern[str]:
    if name in _UNICODE_PATTERNS:
        return _unicode_pattern(name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals()) | _UNICODE_PATTERNS.keys())


def _register_analysis_terms_state() -> None:
    from ..foundation.state_registry import register as _register_state

    for name, fn, sweep in (
        ("analysis.terms.extract_entities", _extract_entities_cached, True),
        ("analysis.terms.extract_terms", _extract_terms_cached, True),
        ("analysis.terms.inflection_stem", _inflection_stem, True),
        ("analysis.terms.compiled_term_pattern", _compiled_term_pattern, False),
        ("analysis.terms.distinctive_query_terms", _distinctive_query_terms_cached, True),
    ):
        _register_state(name, __name__, "lru_cache", fn.cache_clear, sweep=sweep)


_register_analysis_terms_state()
del _register_analysis_terms_state
