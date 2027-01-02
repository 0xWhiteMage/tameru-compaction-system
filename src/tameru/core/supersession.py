"""Temporal supersession: prune stale facts when a later block explicitly
marks them outdated. Self-contained by design — no imports from
compress_context (which consumes this module), so no import cycles.
"""
from __future__ import annotations

import bisect
import contextvars as contextvars
import copy
import re
from typing import Any, Match, cast
from ..foundation.scan_cache import (
    _BOOL_SCAN_BITS as _BOOL_SCAN_BITS,
    _SCAN_CACHE as _SCAN_CACHE,
    _begin_scan_cache as _begin_scan_cache,
    _end_scan_cache as _end_scan_cache,
    _scan_bool_cached as _scan_bool_cached,
    _scan_cached as _scan_cached,
)

_TOKEN_RE = re.compile(r"[a-zA-Z][a-zA-Z0-9_/-]+")
_MIN_CONTENT_TERM_LENGTH = 4

# Minimal stop set — enough for overlap filtering; not the engine's full one.
_STOP = frozenset(
    "a an the is are was were be been being this that these those with into "
    "about for and or of to in on at by from as it its if not no nor but so "
    "than then there here what which who whom whose when where why how does "
    "do did done has have had having will would shall should can could may "
    "might must over under again further once all any both each few more "
    "most other some such only own same too very".split()
)

_SUPERSESSION_MARKERS = (
    " is now ",
    " are now ",
    " has changed",
    " have changed",
    " changed to",
    " changed from",
    " renamed to",
    " moved to",
    " replaced by",
    " replaced with",
    " deprecated",
    " obsolete",
    " no longer ",
    " not enabled",
    " disabled",
    " override",
    " current value",
)

# Assignment supersession: a whole line of the form ``key = value`` or
# ``key: value`` is a definition. A later block that assigns the same
# *distinctive* key a different value is an explicit override — config
# semantics where the last definition wins (``timeout_ms = 30000`` then
# ``timeout_ms = 5000``). No prose marker is required because the
# reassignment itself is the marker.
# Keys may carry interior spaces (`gold_torus position`) — a common shape
# for state-of-scene reports and prose-adjacent config. The distinctive-key
# gate is what keeps prose labels out: a spaced key still needs `_`/`.`/`-`
# or uppercase for the colon form, so `the result is: x` never parses as a
# definition while `gold_torus position: (1, 2, 3)` does.
_ASSIGN_RE = re.compile(
    r"^(?P<indent>\s*)(?P<key>[A-Za-z_][A-Za-z0-9_./\-]*(?: +[A-Za-z0-9_./\-]+)*)\s*(?P<op>=|:)\s*(?P<val>\S(?:.*\S)?)\s*$"
)
# A "parent" line scopes the assignments nested under it: an INI/TOML
# section header (``[database]``) or a YAML mapping key on its own line
# (``database:``). ``host: a`` under ``database:`` and ``host: b`` under
# ``cache:`` at the same indent are DIFFERENT settings — scoping by indent
# alone dropped the earlier section's live value.
_PARENT_RE = re.compile(
    r"^\s*(?:\[\[?\s*(?P<ini>(?:\"[^\"]*\"|'[^']*'|[^\[\]\"']|\"(?![^\"]*\")|'(?![^']*'))+)\s*\]?\]\s*(?:[;#].*)?"
    r"|(?P<yaml>[A-Za-z_][A-Za-z0-9_./\-]*(?: +[A-Za-z0-9_./\-]+)*)\s*:\s*(?:#.*)?)$"
)
# A line past this length is never a section header or a bare mapping
# parent — and per-line regex work on it is bounded.
_MAX_HEADER_LINE = 512
# Sentinel section for lines inside a fenced code block: a config
# example's assignments are documentation, never live settings.
_FENCED_SCOPE = "\x1ffence"
# A function or class definition bounds a local scope — Python ``def``/
# ``class``, JS ``function``, Go ``func``, Rust ``fn``, shell ``function``,
# VB ``sub``, Tcl ``proc`` — so a same-named local in another function
# never reads as a reassignment of this one.
_FUNC_DEF_RE = re.compile(
    r"^\s*(?P<kind>async\s+def|def|function|func|fn|sub|proc|method|defun|class)\s+"
    r"(?P<fn>[A-Za-z_][A-Za-z0-9_.]*)\s*[({:]"
)
_TQ_DELIM_RE = re.compile(r"'''|\"\"\"")
_TQ_OR_LIT_RE = re.compile(r"'''|\"\"\"|'|\"")
# Characters a ``'``/``"`` can follow to open a quoted value: an
# assignment, a separator, whitespace, or another quote of a ``""``/``''``
# pair. A quote after anything else (``it's`` in a YAML plain scalar) is
# text, not a literal opener.
_QUOTE_OPENERS = " \t=:[,{(\"'"
_BRACKET_PAIRS = {"[": "]", "{": "}", "(": ")"}


def _quote_opens(line: str, i: int) -> bool:
    """True when a ``'``/``"`` at ``i`` can start a quoted value.

    Besides the ``_QUOTE_OPENERS`` positions, a Python-style string
    prefix (``r".."``, ``b'..'``, ``u".."``, ``f".."``, ``rb".."``) puts
    the quote right after the prefix letter — but only when the letter
    itself sits at a value position, so ``error's`` stays prose."""
    if i == 0:
        return True
    p = line[i - 1]
    if p in _QUOTE_OPENERS:
        return True
    if p in "rbufRBUF":
        j = i - 2
        # Column 0 is a value position: ``r"…"``/``rb"…"`` opening the
        # line is still a prefixed string (a bare ``ar"`` is not, since
        # the letter before ``r`` fails the opener check).
        if j < 0:
            return True
        return (line[j] in _QUOTE_OPENERS
                or (line[j] in "rbufRBUF"
                    and (j - 1 < 0 or line[j - 1] in _QUOTE_OPENERS)))
    return False


def _odd_backslashes(text: str, pos: int) -> bool:
    n = 0
    i = pos - 1
    while i >= 0 and text[i] == "\\":
        n += 1
        i -= 1
    return n % 2 == 1


def _single_quote_closes(line: str, i: int, bracket: str | None) -> bool:
    """Whether a single quote at ``i`` closes its literal."""
    if not _odd_backslashes(line, i):
        return True
    j = i + 1
    while j < len(line) and line[j] in " \t":
        j += 1
    nxt = line[j] if j < len(line) else ""
    return (
        j >= len(line) or nxt in "#;"
        or (line.find("'", j) < 0 and (
            (nxt == "]" and bracket == "[")
            or (nxt == "}" and bracket == "{")
            or (nxt == ")" and bracket == "(")
            or (nxt == "," and cast(str, bracket) in "[{")))
    )


def _code_comment_pos(line: str, pos: int = 0, semicolon: bool = True,
                      semicolon_separator: bool = False) -> int | None:
    """Offset of the ``#``/``;`` that starts a comment — at column 0 or
    right after whitespace — or ``None``. Single- and double-quoted
    literals are skipped, so a ``#`` inside ``\"a # b\"`` is not one."""
    if (pos == 0 and "#" not in line
            and (not (semicolon or semicolon_separator) or ";" not in line)):
        return None
    dq = sq = False
    prefixed_at: int | None = None
    brackets: list[str] = []  # [{ ( depth outside quoted strings
    sq_bracket: str | None = None  # container the open ' literal sits in
    i = pos
    while i < len(line):
        c = line[i]
        if dq:
            if c == "\\":
                i += 2
                continue
            if c == '"':
                dq = False
                prefixed_at = None
        elif sq:
            if c == "'":
                close = _single_quote_closes(line, i, sq_bracket)
                if close:
                    sq = False
                    sq_bracket = None
                    prefixed_at = None
        elif line.startswith('"""', i) and _quote_opens(line, i):
            # A triple run is ONE delimiter: the quotes inside it are
            # content, not single-quote toggles that misalign the scan.
            # The closer must be unescaped — ``\""""`` is an escaped quote
            # plus content, so retry past an odd backslash run.
            end = i + 3
            while True:
                end = line.find('"""', end)
                if end < 0:
                    return None  # unterminated — the rest is string content
                if not _odd_backslashes(line, end):
                    break
                end += 1
            i = end + 3
            # A run of more than three quotes is trailing content plus the
            # closer (``x = """a""""`` is ``a"``): consume the whole run
            # so the last quote does not open a fresh literal.
            while i < len(line) and line[i] == '"':
                i += 1
            continue
        elif line.startswith("'''", i) and _quote_opens(line, i):
            end = line.find("'''", i + 3)
            if end < 0:
                return None
            i = end + 3
            while i < len(line) and line[i] == "'":
                i += 1
            continue
        elif c == '"' and _quote_opens(line, i):
            dq = True
            prefixed_at = i if i > 0 and line[i - 1] in "rbufRBUF" else None
        elif c == "'" and _quote_opens(line, i):
            sq = True
            sq_bracket = brackets[-1] if brackets else None
            prefixed_at = i if i > 0 and line[i - 1] in "rbufRBUF" else None
        elif c in "[{(":
            brackets.append(c)
        elif c in "]})" and brackets and _BRACKET_PAIRS[brackets[-1]] == c:
            brackets.pop()
        elif c in "#;":
            if c == ";" and semicolon_separator and not brackets:
                return i
            if (c == "#" or semicolon) and (i == 0 or line[i - 1] in " \t"):
                return i
        i += 1
    if prefixed_at is not None and (dq or sq):
        # An unterminated ``r"…"``/``b'…'`` is invalid Python — in a YAML
        # plain scalar the letter is text and ``"`` content, so a real
        # comment may still follow the quote.
        for j in range(prefixed_at + 1, len(line)):
            if line[j] in "#;" and (line[j] == "#" or semicolon) and line[j - 1] in " \t":
                return j
    return None


def _code_part(line: str, semicolon: bool = True, semicolon_separator: bool = False) -> str:
    """The line before its comment or enabled Python statement separator."""
    cm = _code_comment_pos(line, semicolon=semicolon,
                           semicolon_separator=semicolon_separator)
    return line[:cm] if cm is not None else line


def _triple_state(open_kind: str | None, line: str) -> str | None:
    """The still-open triple-quote delimiter after ``line``, or ``None``.

    ``'''`` toggles unconditionally — TOML literals do not escape — while
    ``\"\"\"`` toggles only when not preceded by an odd run of backslashes.
    A delimiter of the other kind inside an open string is content. Once
    a string closes, the rest of the line is code again — a comment
    there (``x = \"\"\"a\"\"\"  # note \"\"\"``) is text, not a fresh
    opener. The comment scan runs once per line: quote-aware, and only
    text after the first close is a candidate anyway."""
    pos = 0
    cut: int | None = None
    lit: str | None = None  # inside a ``'``/``"`` single-line literal
    while True:
        m = _TQ_OR_LIT_RE.search(line, pos)
        if m is None or (cut is not None and open_kind is None and m.start() >= cut):
            return open_kind
        k = m.group(0)
        s = m.start()
        pos = m.end()
        if lit is not None:
            if k[0] == lit and not _odd_backslashes(line, s):
                # The run's first quote closes the literal — ``'t''''`` is
                # ``'t'`` then ``'''`` — so retry one char in and let the
                # leftover quotes form a real ``'''``/``"""`` delimiter.
                lit = None
                pos = s + 1
            continue
        if k in ("'", '"'):
            # A quote inside an open multiline string is content; outside
            # one it opens a literal only where a value can start, so
            # ``x = ' # """'`` never fakes a triple-quote opener.
            if open_kind is None and _quote_opens(line, s):
                lit = k
            continue
        # ``\""""`` is an escaped quote then a REAL ``"""`` at s+1 — a
        # match consumed the run whole, so retry one character in.
        if k == '"""' and _odd_backslashes(line, s):
            pos = s + 1
            continue
        if open_kind is None:
            # A delimiter inside a comment is text — a ``#``/``;`` that
            # started while no string or literal was open bounds the code,
            # so ``x = 1 # use \"\"\"`` never opens a string.
            if cut is None:
                cm = _code_comment_pos(line, 0)
                if cm is not None:
                    cut = cm
                    if s >= cut:
                        continue
            open_kind = k
            # Inside a string a ``#``/``;`` is content, not a comment start —
            # the cut computed outside no longer bounds matches.
            cut = None
        elif k == open_kind:
            open_kind = None
            if cut is None:
                cm = _code_comment_pos(line, pos)
                cut = cm if cm is not None else len(line)


# ``\s{1,256}``: an unbounded run rescans per position (O(n^2) on space-heavy
# values); 256 whitespace before a comment marker is beyond any real value.
_TRAILING_COMMENT_RE = re.compile(r"\s{1,256}(?:#|;).*$")
_MIN_KEY_LENGTH = 5
# Names too generic to be a distinctive ``=`` assignment key: cross-suite
# ``result = PASS`` / ``result = FAIL`` lines are not one setting being
# redefined — they are independent reports that must never supersede.
_GENERIC_EQ_KEYS = frozenset(
    "result status state value name type data output count total code ok".split()
)


_SEVERITY_WORDS = {"info", "error", "warn", "warning", "debug", "trace",
                   "fatal", "critical", "panic", "notice"}
_TYPED_EQUALS_VALUE_RE = re.compile(
    r"(?:[+-]?(?:0x[0-9a-f_]+|0o[0-7_]+|0b[01_]+|"
    r"\d[\d_]*(?:\.\d[\d_]*)?(?:e[+-]?\d[\d_]*)?|inf|nan)|"
    r"\d{4}-\d{2}-\d{2}(?:[t ][0-2]\d:[0-5]\d:[0-5]\d(?:\.\d+)?"
    r"(?:z|[+-][0-2]\d:[0-5]\d)?)?|"
    r"(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?)",
    re.IGNORECASE,
)


def _severity_prefixed_key(key: str, *, uppercase: bool = False) -> bool:
    """True when an assignment-shaped line opens as a log severity."""
    first = key.split(None, 1)[0] if key.split() else ""
    if uppercase:
        return first.isupper() and first.casefold() in _SEVERITY_WORDS
    return ((first.isupper() and first.casefold() in _SEVERITY_WORDS)
            or (" " in key and first.casefold() in _SEVERITY_WORDS))


def _distinctive_key(key: str, op: str) -> bool:
    """A key specific enough that two different values for it cannot both
    be current. Short and generic words (``note``, ``result``, ``value``)
    and — for the ``key: value`` form only — plain prose labels are out:
    ``effects: none`` is a sentence, ``connect_timeout_ms: 5000`` is a
    definition."""
    k = key.casefold()
    if len(k) < _MIN_KEY_LENGTH or k in _STOP or k in _OVERLAP_STOP:
        return False
    if op == "=" and k in _GENERIC_EQ_KEYS:
        return False
    # A key opening with an uppercase severity token is a log prefix —
    # `INFO worker_pool: started` is an event row, not a definition. Lowercase
    # severities get the same reading only when the token prefixes a longer
    # spaced key: `debug = true` remains a setting, while
    # `debug core_loop: iteration 5` remains a log event.
    if _severity_prefixed_key(key):
        return False
    # A spaced key is prose unless it carries technical punctuation —
    # `gold_torus position` is a state-report field, but the word run in
    # `ERROR payment gateway timeout order=991` is a log line's prefix and
    # must never parse as a definition. Colon keys need the same evidence:
    # `effects: none` is a sentence.
    if (op == ":" or " " in key) and "_" not in k and "." not in k and "-" not in k \
            and not key.isupper():
        return False
    return True


def _norm_assign_value(val: str) -> str:
    v = _TRAILING_COMMENT_RE.sub("", val).strip().strip("'\"")
    return " ".join(v.casefold().split())


_PROSE_SEQUENCE_PARENT = "\x1fprose-sequence"


def _in_prose_sequence(state: list[Any]) -> bool:
    return any(p.startswith(_PROSE_SEQUENCE_PARENT) for _indent, p in state[1])


def _close_ended_prose_sequences(state: list[Any], indent: int) -> None:
    sequence_end = next(
        (index for index, (parent_indent, parent) in enumerate(state[1])
         if parent.startswith(_PROSE_SEQUENCE_PARENT) and parent_indent >= indent),
        None,
    )
    if sequence_end is not None:
        del state[1][sequence_end:]


def _confirmed_yaml_sequence_context(state: list[Any], confirmed_scopes: set[tuple[Any, ...]] | None) -> bool:
    """A strict ancestor has positive settings evidence for this occurrence."""
    if not confirmed_scopes or not state[1]:
        return False
    path = tuple(p for _indent, p in state[1])
    return any(
        ("yamlseq", state[0], path[:depth],
         state[10].get((state[0], path[:depth]), 1)) in confirmed_scopes
        for depth in range(1, len(path))
    ) if len(state) > 10 else False


def _advance(state: list[Any], line: str, confirmed_scopes: set[tuple[Any, ...]] | None=None) -> str | None:
    """Fold one non-blank line into ``state`` = ``[section, parents, arrays, fence]``.

    Returns ``"ini"``/``"yaml"``/``"fence"`` when the line was a header or
    sits inside a fenced code block, else ``None``.
    INI/TOML sections hold their body at the same indent as the header, so
    a section name cannot live in the indent stack — it is tracked
    separately. YAML mapping parents are indent-scoped and stack normally.
    A ``[[name]]`` TOML array header opens a fresh ``name§k`` scope per
    occurrence: two array entries are siblings, not one table redefined,
    so a later entry must never supersede an earlier one's fields. A
    ``[name.sub]`` header under an array element scopes to that element —
    TOML attaches it to the LAST ``[[name]]`` — so each entry's subtable is
    its own table too.
    Lines inside a ```/~~~ fenced block are documentation, not settings:
    a config example's ``k = v`` never redefines the live ``k = v``."""
    line_indent = len(line) - len(line.lstrip())
    scalar_indent = state[11] if len(state) > 11 else None
    if scalar_indent is not None:
        if line_indent > scalar_indent:
            return "yamlscalar"
        state[11] = None
    lstripped = line.lstrip()
    indent = line_indent
    if (len(state) > 12 and state[12] is not None and indent <= state[12]
            and state[3] is None and state[5] is None
            and not lstripped.startswith(("#", ";"))):
        state[12] = None
    if lstripped.startswith(("```", "~~~")):
        _close_ended_prose_sequences(state, indent)
    fence = state[3] if len(state) > 3 else None
    if fence is not None:
        closer = re.match(r"(`{3,}|~{3,})\s*$", lstripped)
        if closer and closer.group(1)[0] == fence[0] and len(closer.group(1)) >= len(fence):
            state[3] = None
            if len(state) > 4:
                state[4] = None
        return "fence"
    if lstripped.startswith("```") or lstripped.startswith("~~~"):
        # The marker is the whole run: a ``` line does not close a ````
        # fence, and the opener line is remembered so a restored line can
        # be wrapped in its own fence pair, not the document's first.
        marker = cast(Match[str], re.match(r"(`{3,}|~{3,})", lstripped)).group(0)
        if len(state) > 3:
            state[3] = marker
        else:
            state.append(marker)
        if len(state) > 4:
            state[4] = line
        else:
            state.append(line)
        return "fence"
    # A line inside a triple-quoted string is content: it neither scopes
    # the lines around it nor ends a scope — a flush-left line inside a
    # docstring or TOML multiline value is not a dedent, so the enclosing
    # function's settings stay in scope. The opener line is string content
    # too: ``x = \"\"\"`` assigns a multiline value, not a redefinable scalar.
    tq = state[5] if len(state) > 5 else None
    if tq is not None:
        state[5] = _triple_state(tq, line)
        return "str"
    # Comment text is not string syntax: ``note = 1 # see \"\"\"docs`` and
    # a flush-left ``# see \"\"\"`` line do not open a string.
    if lstripped.startswith(("#", ";")):
        # Markdown headings are prose structure even though '#' is also a
        # config comment marker: an uncertain bullet never scopes across one.
        if re.match(r"#{1,6}(?:\s|$)", lstripped):
            _close_ended_prose_sequences(state, indent)
        # Indentationless comments do not dedent YAML-style mappings. Leaving
        # the parent stack intact also keeps scoped log boundaries active for
        # indented rows after the comment.
        return None
    code_part = _code_part(line)
    _close_ended_prose_sequences(state, indent)
    if _TQ_DELIM_RE.search(code_part) and _triple_state(None, code_part) is not None:
        while state[1] and state[1][-1][0] >= indent:
            state[1].pop()
        while len(state) <= 5:
            state.append(None)
        state[5] = _triple_state(None, code_part)
        return "str"
    # Match a bounded prefix rather than skipping long lines: a header
    # with a long trailing comment is still a header (the pattern's tail
    # accepts any comment text), and the bound keeps per-line regex cost.
    pm = _PARENT_RE.match(line[:_MAX_HEADER_LINE])
    if pm and len(line) > _MAX_HEADER_LINE:
        # A truncated match is only honest when whatever follows the cut
        # is whitespace or comment text — a cut landing inside trailing
        # whitespace before non-comment junk would fabricate a header
        # the full line never contained.
        # A ']'-prefixed tail is a closer only when the cut landed
        # inside it ('[[name]]' split at ']'): a ']' after the match
        # otherwise is stray junk — '[x] ]#note' is no header, and
        # accepting it scopes later settings under a fabricated table.
        tail = line[_MAX_HEADER_LINE:]
        if line[_MAX_HEADER_LINE - 1] == "]":
            tail = tail.lstrip("]")
        tail = tail.lstrip(" \t\r")
        body = line[pm.end("ini" if pm["ini"] is not None else "yaml"):_MAX_HEADER_LINE]
        if not (tail == "" or tail[0] in "#;" or "#" in body or ";" in body):
            pm = None
    if pm and pm["ini"] is not None and _in_prose_sequence(state):
        pm = None
    if pm and pm["ini"] is not None:
        ini = pm["ini"].strip()
        # A quoted TOML name with no dot is the same table as its bare
        # spelling ('["database"]' == '[database]' — TOML treats a quoted
        # key as the literal key), so it folds identically. A quoted
        # name WITH a dot ('"db.primary"') is one literal key, not the
        # nested '[db.primary]', and keeps its quotes to stay distinct;
        # '[""]' is a name too — the empty name is not the top level.
        # Bare names fold, matching INI convention. The strip only fires
        # on a MATCHED pair — an unmatched leading quote ('['90s]') is a
        # name starting with an apostrophe, not a quoted name missing a
        # char.
        if ini[:1] in "\"'" and ini[-1:] == ini[:1] and ini[1:-1] and "." not in ini[1:-1]:
            name = ini[1:-1].casefold()
        else:
            name = ini if ini[:1] in "\"'" else ini.casefold()
        if line.lstrip().startswith("[["):
            # A new element ends the previous one: array registrations
            # nested under it (``a.arr`` and deeper) belonged to that
            # element, so they must not capture paths below the new one —
            # ``[a.arr.x]`` after a fresh ``[[a]]`` is a plain table of the
            # NEW element in TOML, never part of the old element's array.
            # Numbering is continuous per array path across the document —
            # it survives the invalidation below in a control-keyed side
            # table so the second element's first ``[[a.b]]`` is still the
            # array's entry 2. The side tables key on tuples: this pass runs
            # on log text too, where a header name can hold ANY character
            # (including ``\x1f``), so no string sentinel is collision-proof.
            counts = state[2].setdefault(("\x1fc",), {})
            # The name registry is one sorted list: dotted descendants of a
            # name sort into one contiguous range, so invalidating one
            # element's nested arrays bisects the range and drops it — no
            # rescan of every active path per header, and no per-prefix
            # index memory (a deep chain otherwise amplifies input memory
            # by its depth). Insertion is a bounded memmove.
            registry = state[2].setdefault(("\x1freg",), [])
            prefix = name + "."
            lo = bisect.bisect_left(registry, prefix)
            hi = lo
            while hi < len(registry) and registry[hi].startswith(prefix):
                hi += 1
            for key in registry[lo:hi]:
                state[2].pop(key, None)
            if hi > lo:
                registry[lo:hi] = []
            count = counts.get(name, 0) + 1
            counts[name] = count
            scope = f"{name}\x1f{count}"
            root = name
            attach = None
            while "." in root:
                root = root.rsplit(".", 1)[0]
                if state[2].get(root):
                    attach = root
                    break
            if attach is not None:
                # ``[[a.b]]`` is an array under the last ``[[a]]`` element —
                # the parent's whole element scope prefixes it, so a nested
                # array can never collide with a top-level one of the same
                # name (``a\x1f1\x1fa.b\x1f1`` vs a bare ``a.b\x1f1``).
                scope = f"{state[2][attach][1]}\x1f{scope}"
            state[0] = scope
            # Each entry keeps its own index AND its full element scope —
            # the scope is what ``[name.sub]`` prefixes itself with when it
            # attaches under the last element.
            state[2][name] = (count, scope)
            at = bisect.bisect_left(registry, name)
            if at >= len(registry) or registry[at] != name:
                registry.insert(at, name)
        else:
            # ``[name.sub]`` always attaches to the LAST ``[[name]]``
            # element — TOML keeps absorbing ``name.*`` tables for the
            # rest of the document, so an intervening ``[other]`` header
            # (or a deeper ``[name.tls]`` already under the element) must
            # not break the attachment. The longest prefix that is a
            # tracked array root wins, so ``[a.b.c]`` under ``[[a.b]]``
            # attaches to the ``a.b`` element too — prefixing with that
            # element's full scope (a nested ``a.b`` under ``[[a]]`` is a
            # different table from a top-level ``[[a.b]]``).
            root = name
            attach = None
            while "." in root:
                root = root.rsplit(".", 1)[0]
                if state[2].get(root):
                    attach = root
                    break
            if attach is not None:
                state[0] = (f"{state[2][attach][1]}"
                            f"\x1f{name[len(attach) + 1:]}")
            else:
                state[0] = name
        state[1].clear()
        return "ini"
    # YAML permits an indentless sequence as a mapping value (`key:\n- item`):
    # the marker at the key's own indentation still belongs to that key.
    sequence_item = re.match(r"\s*-(?:\s|$)", line) is not None
    if sequence_item:
        while state[1] and state[1][-1][0] > indent:
            state[1].pop()
    sequence_yaml = (sequence_item
                     and _confirmed_yaml_sequence_context(state, confirmed_scopes))
    if sequence_yaml:
        _config_segment_state(state)
    if sequence_yaml and state[12] is None:
        # A confirmed mapping identifies the list, not a reassignment
        # history shared by its independent elements.
        state[12] = indent
    while state[1] and state[1][-1][0] >= indent:
        if (sequence_item and state[1][-1][0] == indent
                and not state[1][-1][1].startswith(("fn ", "cls "))
                and sequence_yaml):
            break
        state[1].pop()
    if sequence_item and not sequence_yaml:
        label = " ".join(line.strip().split())[:80]
        state[1].append((indent, _PROSE_SEQUENCE_PARENT + " " + label))
    # A class declaration is code, not a YAML mapping: with spaced keys
    # admitted, `class Widget:` is parent-shaped, and reading it as YAML
    # both hides the code scope and scopes the body under a fabricated
    # setting parent. The funcdef check wins over the parent shape.
    if pm and _FUNC_DEF_RE.match(line) is None:
        state[0] = ""
        # YAML keys are case-sensitive, so the parent keeps its spelling:
        # `Worker Pool:` and `worker pool:` are different mappings.
        state[1].append((indent, pm["yaml"]))
        return "yaml"
    elif pm:
        pm = None
    fm = _FUNC_DEF_RE.match(line)
    if fm is not None:
        # A code scope — a function or class body — bounds a local scope
        # the way a section header does: ``x = 1`` in ``def f`` and
        # ``x = 2`` in ``def g`` are different settings, not a
        # reassignment. It stacks on the indent parents: a dedented line
        # ends it, ``def run`` in ``class A`` never merges with
        # ``def run`` in ``class B``, and the name keeps its case —
        # ``def Parse`` and ``def parse`` are different functions.
        # The keyword is part of the scope: `func worker` (Go) and `method
        # worker` are not the same declaration as Python's `def worker`,
        # and collapsing every non-class kind to one `fn` scope merges
        # their bodies into one imagined reassignment history.
        kw = " ".join(fm.group("kind").split())
        kind = "cls" if kw == "class" else "fn " + kw
        state[1].append((indent, kind + " " + fm.group("fn")))
        return "func"
    assignment = _ASSIGN_RE.match(line)
    if (assignment and _yaml_block_scalar_header(assignment)
            and (not state[0] or state[1])):
        _config_segment_state(state)
        state[11] = indent
    return None


# ``{0,254}`` bounds the field-name run: these are matched at every candidate
# position of an unbounded line, so an unbounded ``*`` made the position loop
# quadratic on long identifier runs. 255 chars is far past any real field.
_FIELD_START_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_./-]{0,254}=")
_EVENT_SEMICOLON_FIELD_RE = re.compile(r"\s{0,32}[A-Za-z_][A-Za-z0-9_./-]{0,254}=")
_NUMERIC_HASH_REF_RE = re.compile(r"[0-9]+(?=$|[\s,;:])")


def _quote_mask(value: str) -> list[bool]:
    """Offsets outside single/double quoted literals in a scalar value."""
    out = [True] * len(value)
    quote = None
    escaped = False
    brackets: list[str] = []
    sq_bracket: str | None = None
    quote_start: int | None = None
    quote_prefixed = False
    for i, ch in enumerate(value):
        if quote is not None:
            out[i] = False
            if escaped:
                escaped = False
            elif quote == '"' and ch == "\\":
                escaped = True
            elif ch == quote and (quote == '"' or _single_quote_closes(value, i, sq_bracket)):
                quote = None
                sq_bracket = None
                quote_start = None
                quote_prefixed = False
            continue
        if ch in ("\"", "'") and _quote_opens(value, i):
            quote = ch
            sq_bracket = brackets[-1] if ch == "'" and brackets else None
            quote_start = i
            quote_prefixed = i > 0 and value[i - 1] in "rbufRBUF"
            out[i] = False
            continue
        if ch in "[{(":
            brackets.append(ch)
        elif ch in "]})" and brackets and _BRACKET_PAIRS[brackets[-1]] == ch:
            brackets.pop()
    if quote is not None and quote_prefixed and quote_start is not None:
        # An unterminated prefixed Python string is invalid; in a YAML/plain
        # scalar its prefix and quote are ordinary text instead.
        for i in range(quote_start, len(value)):
            out[i] = True
    return out


def _unquoted_spelling(value: str) -> str:
    """Value text with quoted contents blanked at the same offsets."""
    mask = _quote_mask(value)
    return "".join(ch if mask[i] else " " for i, ch in enumerate(value))


def _unquoted_field_boundary(value: str) -> bool:
    """A whitespace/comma key=value boundary outside quoted value text."""
    mask = _quote_mask(value)
    unquoted_equals = False
    unquoted_url = False
    unquoted_tail = ""
    for i, ch in enumerate(value):
        if not mask[i]:
            unquoted_tail = ""
            continue
        if ch in " \t," and _FIELD_START_RE.match(value, i + 1) is not None:
            return True
        if (ch == ";" and _EVENT_SEMICOLON_FIELD_RE.match(value, i + 1) is not None
                and (i == 0 or value[i - 1] in " \t,"
                     or not (unquoted_equals or unquoted_url))):
            return True
        if ch == "=":
            unquoted_equals = True
        elif ch == "/" and unquoted_tail == ":/":
            unquoted_url = True
        unquoted_tail = (unquoted_tail + ch)[-2:]
    return False


def _spaced_equals_event(m: Match[str], line: str, in_setting_scope: bool = False) -> bool:
    """A spaced key joined directly to ``=`` is usually a key=value event.

    Multiple unquoted fields are strong event evidence. A single field is
    ambiguous: inside an INI/TOML/YAML setting scope it can still be a spaced
    option, while an unscoped row is preserved as an event rather than
    risking a destructive reassignment decision.
    """
    if not (m["op"] == "=" and " " in m["key"]
            and not line[:m.start("op")].endswith((" ", "\t"))):
        return False
    value = m["val"]
    comment = _code_comment_pos(line)
    while (comment is not None
           and ((line[comment] == ";" and _EVENT_SEMICOLON_FIELD_RE.match(line, comment + 1) is not None)
                or (line[comment] == "#" and _NUMERIC_HASH_REF_RE.match(line, comment + 1) is not None))):
        comment = _code_comment_pos(line, comment + 1)
    if comment is not None and comment >= m.start("val"):
        value = line[m.start("val"):comment]
    hash_comment = re.search(r"#[0-9]+:", _unquoted_spelling(value))
    if hash_comment is not None:
        field_start = hash_comment.end()
        while field_start < len(value) and value[field_start].isspace():
            field_start += 1
        if _FIELD_START_RE.match(value, field_start) is None:
            value = value[:hash_comment.start()]
    return _unquoted_field_boundary(value) or not in_setting_scope


_YAML_BLOCK_SCALAR_RE = re.compile(r"^[|>](?:\d[+-]?|[+-]\d?)?\s*(?:#.*)?$")


def _yaml_block_scalar_header(m: Match[str]) -> bool:
    """A colon-form YAML block-scalar header (``key: |`` or ``key: >``)."""
    return bool(m and m["op"] == ":" and _YAML_BLOCK_SCALAR_RE.match(_code_part(m["val"]).strip()))


_OPERATIONAL_FIELD_SUFFIXES = frozenset({
    "id", "uuid", "guid", "trace", "span", "request", "response", "correlation",
    "transaction", "event", "status", "method", "path", "latency", "duration",
    "level", "message", "error",
})


def _operational_reading_key(key: str) -> bool:
    """A key shaped like per-event telemetry rather than a durable setting.

    Such a row can appear in structured logs under a bracketed component heading,
    so it is not independent proof that the surrounding scope is configuration.
    A second durable setting can still confirm the scope; refusing telemetry keys
    only preserves more text when the evidence is ambiguous.
    """
    separated = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", key.strip())
    parts = [part for part in re.split(r"[_.\-/ ]+", separated.casefold()) if part]
    return bool(parts and parts[-1] in _OPERATIONAL_FIELD_SUFFIXES)


def _boolean_severity_scalar(m: Match[str]) -> bool:
    """An uppercase severity key assigning a plain boolean scalar."""
    if not m:
        return False
    value = _code_part(m["val"]).strip().casefold()
    key = m["key"].strip()
    return value in {"true", "false"} and key.isupper() and key.casefold() in _SEVERITY_WORDS


def _independent_settings_key(m: Match[str], block_scalar_structure: bool = True) -> bool:
    """Telemetry-shaped scalar keys do not independently prove configuration.

    A block-scalar header is different inside YAML: ``message: |`` is explicit
    YAML structure, not a one-line log field. Under a bracketed INI/log heading
    it remains ambiguous, so it does not receive that exemption there. Boolean
    uppercase severity rows have the same precedence: an indented YAML scalar
    can be configuration, while the same row under a bracketed heading can be
    a log boundary and must not erase earlier readings.
    """
    if not m:
        return False
    if _boolean_severity_scalar(m):
        return bool(m["indent"] and block_scalar_structure)
    return bool(not _operational_reading_key(m["key"])
                or (block_scalar_structure and _yaml_block_scalar_header(m)))


def _unambiguous_setting_line(m: Match[str], line: str) -> bool:
    """This assignment shape is settings evidence independent of spaced ``key=value`` rows."""
    return bool(m and (m["op"] == ":" or " " not in m["key"]
                       or line[:m.start("op")].endswith((" ", "\t"))))


def _positive_settings_context(text: str) -> bool:
    """The fragment has independent settings evidence near a heading.

    The ambiguous spaced rows themselves do not count as evidence; mixed log
    output can carry a bracketed heading and rows of the same shape. A pure
    INI/YAML control must instead include an unambiguous assignment (or use
    the colon/whitespace-separated spelling) before reassignment is enabled.
    """
    header = evidence = False
    for line in (text or "").split("\n"):
        if not line.strip():
            continue
        stripped = line.strip()
        if stripped.startswith(("#", ";")):
            continue
        if len(line) <= _MAX_HEADER_LINE and _PARENT_RE.match(line):
            header = True
            continue
        m = cast(Match[str], _ASSIGN_RE.match(line))
        if (m and _unambiguous_setting_line(m, line) and not _boolean_severity_scalar(m)
                and _independent_settings_key(m)):
            evidence = True
    return header and evidence


def _scope_identity(state: list[Any]) -> tuple[Any, ...]:
    return (state[0], tuple(p for _i, p in state[1]))


def _scope_within(scope: tuple[Any, ...], boundary: tuple[Any, ...]) -> bool:
    """True when ``scope`` is inside ``boundary``'s section/parent subtree."""
    section, parents = scope
    b_section, b_parents = boundary
    return cast(bool, section == b_section and parents[:len(b_parents)] == b_parents)


def _log_boundary_list(state: list[Any]) -> list[Any]:
    """Active log-boundary scopes, accepting older single-scope state."""
    if len(state) <= 9 or state[9] is None:
        return []
    return list(state[9]) if isinstance(state[9], list) else [state[9]]


def _set_log_boundaries(state: list[Any], boundaries: list[Any]) -> None:
    if len(state) > 8:
        state[8] = bool(boundaries)
    if len(state) > 9:
        state[9] = boundaries or None


def _active_log_boundaries(state: list[Any]) -> list[Any]:
    """Log boundaries whose scope subtree still contains the current line."""
    current = _scope_identity(state)
    return [b for b in _log_boundary_list(state)
            if _scope_within(current, b)]


_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
_BASIC_ESCAPES = frozenset('btnfr"\\e')


def _valid_basic_escapes(text: str) -> bool:
    """Every backslash in a TOML basic string starts a valid escape."""
    pos = 0
    while pos < len(text):
        if text[pos] != "\\":
            pos += 1
            continue
        if pos + 1 >= len(text):
            return False
        escape = text[pos + 1]
        if escape in _BASIC_ESCAPES:
            pos += 2
            continue
        if escape not in {"u", "U", "x"}:
            return False
        digits = {"x": 2, "u": 4, "U": 8}[escape]
        end = pos + 2 + digits
        if end > len(text) or any(ch not in _HEX_DIGITS for ch in text[pos + 2:end]):
            return False
        codepoint = int(text[pos + 2:end], 16)
        if codepoint > 0x10FFFF or 0xD800 <= codepoint <= 0xDFFF:
            return False
        pos = end
    return True


def _whole_triple_quoted_scalar(value: str, validate_escapes: bool = True) -> bool:
    """The value is one complete TOML triple-quoted scalar."""
    if len(value) < 6 or value[:3] != value[-3:] or value[:3] not in ("'''", '"""'):
        return False
    quote = value[0]
    if quote == '"' and validate_escapes and not _valid_basic_escapes(value[3:-3]):
        return False
    pos = 3
    while (start := value.find(quote, pos)) != -1:
        pos = start + 1
        while pos < len(value) and value[pos] == quote:
            pos += 1
        count = pos - start - (quote == '"' and _odd_backslashes(value, start))
        if count >= 3:
            # TOML allows one or two literal quotes just before the close.
            return pos == len(value) and count <= 5
    return False


def _whole_quoted_scalar(value: str, validate_escapes: bool = True) -> bool:
    """The value is one quoted scalar, not several quoted log fragments."""
    if _whole_triple_quoted_scalar(value, validate_escapes):
        return True
    if len(value) < 2 or value[0] != value[-1] or value[0] not in "'\"":
        return False
    quote = value[0]
    inner = value[1:-1]
    if quote == "'":
        return quote not in inner
    if validate_escapes and not _valid_basic_escapes(inner):
        return False
    for index, char in enumerate(inner):
        if char != quote:
            continue
        backslashes = 0
        pos = index - 1
        while pos >= 0 and inner[pos] == "\\":
            backslashes += 1
            pos -= 1
        if backslashes % 2 == 0:
            return False
    return True


def _whole_python_quoted_scalar(value: str) -> bool:
    """The value is one complete Python quoted scalar."""
    if len(value) >= 6 and value[:3] == value[-3:] and value[:3] in ("'''", '\"\"\"'):
        delimiter = value[:3]
        if _odd_backslashes(value, len(value) - 3):
            return False
        inner = value[3:-3]
        pos = 0
        while (start := inner.find(delimiter, pos)) != -1:
            if not _odd_backslashes(inner, start):
                return False
            pos = start + 1
        return True
    if len(value) < 2 or value[0] != value[-1] or value[0] not in "'\"":
        return False
    if _odd_backslashes(value, len(value) - 1):
        return False
    quote = value[0]
    inner = value[1:-1]
    for index, char in enumerate(inner):
        if char == quote and not _odd_backslashes(inner, index):
            return False
    return True


def _unclosed_python_multiline_string_start(value: str) -> bool:
    """The value is one still-open Python triple-quoted string."""
    for delimiter in ("'''", '\"\"\"'):
        if not value.startswith(delimiter):
            continue
        inner = value[3:]
        pos = 0
        while (start := inner.find(delimiter, pos)) != -1:
            if not _odd_backslashes(inner, start):
                return False
            pos = start + 1
        return True
    return False


def _valid_open_basic_escapes(text: str) -> bool:
    """TOML escapes so far in a multiline basic string's first line."""
    if _valid_basic_escapes(text):
        return True
    if not text.endswith("\\"):
        return False
    backslashes = 0
    pos = len(text) - 1
    while pos >= 0 and text[pos] == "\\":
        backslashes += 1
        pos -= 1
    return backslashes % 2 == 1 and _valid_basic_escapes(text[:-1])


def _unclosed_multiline_string_start(value: str) -> bool:
    """The value is one still-open TOML multiline string opener."""
    for delimiter in ("'''", '\"\"\"'):
        if not value.startswith(delimiter):
            continue
        inner = value[3:]
        if delimiter == '\"\"\"' and not _valid_open_basic_escapes(inner):
            return False
        pos = 0
        while pos < len(inner):
            if inner.startswith(delimiter, pos):
                return False
            pos += 2 if delimiter == '\"\"\"' and inner[pos] == "\\" else 1
        return True
    return False


_PY_EVAL_RHS_MAX = 256
_PY_RHS_PREFIX_RE = re.compile(r"(?:rb|br|rf|fr|r|b|u|f)(?=['\"])", re.IGNORECASE)
_PY_RHS_ATTR_RE = re.compile(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*){1,8}")


def _python_eval_rhs(value: str) -> bool:
    """The value is one affirmative Python assignment RHS shape — ``None``,
    a prefixed string literal (``r"verbose"``, ``f"..."``), or a dotted
    attribute reference (``logging.DEBUG``). Bounded and purely syntactic:
    no parser, no warnings, and multi-word log prose never qualifies."""
    if not value or len(value) > _PY_EVAL_RHS_MAX:
        return False
    if value == "None":
        return True
    prefix = _PY_RHS_PREFIX_RE.match(value)
    if prefix is not None and _whole_python_quoted_scalar(value[prefix.end():]):
        return True
    return _PY_RHS_ATTR_RE.fullmatch(value) is not None


def _typed_equals_value(value: str, validate_escapes: bool = True,
                        python_strings: bool = False) -> bool:
    """A scalar shape configuration or Python code can express directly."""
    if python_strings:
        return (_whole_python_quoted_scalar(value)
                or _TYPED_EQUALS_VALUE_RE.fullmatch(value) is not None
                or _python_eval_rhs(value))
    if _whole_quoted_scalar(value, validate_escapes):
        return True
    return _TYPED_EQUALS_VALUE_RE.fullmatch(value) is not None


_TOML_VALUE_TOKEN_RE = re.compile(r'''(?:"[^"\\]*(?:\\.[^"\\]*)*"|'[^']*'|[^ \t,\[\]{}="'#]+)''')
# Segment count and bare-key length are bounded: real TOML inline tables are
# shallow, and unbounded repeats let crafted keys backtrack quadratically.
# (Callers additionally cap the candidate value at 4096 chars.)
_TOML_INLINE_KEY_PART = r'''(?:[A-Za-z0-9_-]{1,64}|"[^"\\]{0,512}(?:\\.[^"\\]{0,512}){0,64}"|'[^']{0,512}')'''
_TOML_INLINE_KEY_RE = re.compile(rf"{_TOML_INLINE_KEY_PART}(?:[ \t]*\.[ \t]*{_TOML_INLINE_KEY_PART}){{0,32}}[ \t]*=")
_TOML_DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}")
_TOML_SPACE_TIME_RE = re.compile(
    r"(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?"
    r"(?:[zZ]|[+-](?:[01]\d|2[0-3]):[0-5]\d)?"
)


def _typed_equals_collection(value: str) -> bool:
    """Recognize a bounded, complete TOML array or inline table, not a log tag."""
    if len(value) > 4096 or not value.startswith(("[", "{")):
        return False
    stack = [("]", "array_start") if value[0] == "[" else ("}", "table_start")]
    pos = 1
    while stack:
        while pos < len(value) and value[pos] in " \t":
            pos += 1
        if pos == len(value):
            return False
        close, phase = stack[-1]
        char = value[pos]
        if char == close and phase in {"array_start", "table_start", "after"}:
            stack.pop()
            pos += 1
        elif phase == "after":
            if char != ",":
                return False
            stack[-1] = (close, "array_start" if close == "]" else "key")
            pos += 1
        elif phase in {"table_start", "key"}:
            key = _TOML_INLINE_KEY_RE.match(value, pos)
            if key is None:
                return False
            stack[-1] = (close, "value")
            pos = key.end()
        else:
            stack[-1] = (close, "after")
            if char in "[{":
                stack.append(("]", "array_start") if char == "[" else ("}", "table_start"))
                pos += 1
            else:
                token = _TOML_VALUE_TOKEN_RE.match(value, pos)
                if token is None:
                    return False
                item = token.group()
                end = token.end()
                if _TOML_DATE_RE.fullmatch(item):
                    spaced = end
                    while spaced < len(value) and value[spaced] in " \t":
                        spaced += 1
                    time_part = _TOML_SPACE_TIME_RE.match(value, spaced)
                    if time_part is not None and (time_part.end() == len(value)
                                                  or value[time_part.end()] in " \t,]}"):
                        combined = value[token.start():time_part.end()]
                        if _typed_equals_value(combined):
                            item = combined
                            end = time_part.end()
                if item not in {"true", "false"} and not _typed_equals_value(item):
                    return False
                pos = end
    return pos == len(value)


def _severity_comment_is_event(value: str) -> bool:
    if value.startswith(";"):
        return _EVENT_SEMICOLON_FIELD_RE.match(value, 1) is not None
    ref = _NUMERIC_HASH_REF_RE.match(value, 1)
    if ref is None:
        return False
    tail = value[ref.end():].lstrip()
    if tail.startswith(":"):
        tail = tail[1:].lstrip()
    return _FIELD_START_RE.match(tail) is not None


def _confirmed_yaml_mapping_scope(state: list[Any], confirmed_scopes: set[tuple[Any, ...]] | None) -> bool:
    """Positive evidence that the current parent chain is a YAML mapping.

    The first confirmation scan is optimistic so later independent settings can
    establish the chain; subsequent passes require that established evidence.
    """
    if not state[1]:
        return False
    if confirmed_scopes is None:
        return True
    section = state[0]
    path = tuple(p for _indent, p in state[1])
    segment = state[7] if len(state) > 7 else None
    return any(("yamlmap", (section, path[:depth]), segment) in confirmed_scopes for depth in range(1, len(path) + 1))


def _severity_log_assignment(m: Match[str], in_setting_scope: bool = False, *,
                             in_code_scope: bool = False, opens_multiline: bool = False,
                             ini_semicolon: bool = False, in_yaml_scope: bool = False) -> bool:
    """Assignment-shaped text whose key/operator shape is a log prefix."""
    if _comment_only_value(m):
        payload = m["val"].lstrip()
        if not _severity_comment_is_event(payload):
            return False
    if m["op"] == ":":
        value = _code_part(m["val"]).strip().casefold()
        key = m["key"].strip()
        if (value in {"true", "false"} and key.isupper()
                and key.casefold() in _SEVERITY_WORDS):
            # Indented scalar keys inside a YAML mapping are nested configuration evidence; elsewhere a
            # boolean severity row remains an ambiguous log boundary so independent readings survive.
            return not (m["indent"] and in_yaml_scope)
        return _severity_prefixed_key(m["key"])
    if " " not in m["key"]:
        key = m["key"].strip()
        if key.isupper() and key.casefold() in _SEVERITY_WORDS:
            # A plain-message uppercase severity assignment is a level plus
            # message even with ``=``. Complete typed values in a recognized
            # setting/code scope do not break it; complete collections are
            # settings only in a confirmed settings scope.
            comment_at = _code_comment_pos(m["val"], semicolon=ini_semicolon)
            if (ini_semicolon and comment_at is not None
                    and _severity_comment_is_event(m["val"][comment_at:].lstrip())):
                return True
            raw_value = _code_part(m["val"], semicolon=ini_semicolon,
                                   semicolon_separator=in_code_scope).strip()
            value = raw_value.casefold()
            if value in {"true", "false"}:
                return False
            if (in_setting_scope or in_code_scope) and _typed_equals_value(
                    raw_value, validate_escapes=not in_code_scope,
                    python_strings=in_code_scope):
                return False
            python_multiline = (in_code_scope and opens_multiline
                                and _unclosed_python_multiline_string_start(raw_value))
            toml_multiline = (in_setting_scope and opens_multiline
                              and _unclosed_multiline_string_start(raw_value))
            return not ((in_setting_scope and (toml_multiline or _typed_equals_collection(raw_value)))
                        or python_multiline)
        return False
    if _severity_prefixed_key(m["key"], uppercase=True):
        return True
    # Lowercase multiword INI options usually space before the operator
    # (`debug output = console`); compact key=value text is the ambiguous log
    # shape. Whitespace after the operator is value spacing, not an INI cue.
    # Treat the compact lowercase form as a log boundary because mistaking a
    # real log for settings can delete independent telemetry, while the
    # reverse only preserves more text.
    op_start = m.start("op")
    compact = op_start == 0 or not m.string[op_start - 1].isspace()
    return compact and _severity_prefixed_key(m["key"])


def _config_segment_state(state: list[Any]) -> None:
    while len(state) <= 12:
        if len(state) == 6:
            state.append(0)
        elif len(state) == 8:
            state.append(False)
        elif len(state) == 10:
            state.append({})
        else:
            state.append(None)
    if state[6] is None:
        state[6] = 0
    if len(state) > 10 and state[10] is None:
        state[10] = {}


def _config_segment(state: list[Any], line: str, kind: str | None, in_string: bool | str | None = False,
                    confirmed_scopes: set[tuple[Any, ...]] | None = None,
                    provisional_settings: bool = False) -> int | None:
    """Current contiguous configuration-section generation.

    Blank lines and comments do not end a section; ordinary output does.
    Each new INI/YAML heading starts a new generation so evidence from an
    earlier occurrence of the same scope name cannot validate later rows.
    """
    _config_segment_state(state)
    stripped = line.strip()
    if kind in {"ini", "yaml"}:
        state[6] += 1
        state[7] = state[6]
        if kind == "yaml" and len(state) > 10:
            current_identity = _scope_identity(state)
            state[10][current_identity] = state[10].get(current_identity, 0) + 1
        # A nested YAML mapping remains inside any active ancestor boundary;
        # a sibling mapping or a new INI section is outside those scopes.
        boundaries = _active_log_boundaries(state) if kind == "yaml" else []
        if kind == "yaml":
            # This heading opens a fresh occurrence of its own mapping even
            # when the path spelling repeats; ancestor boundaries still apply.
            current = _scope_identity(state)
            boundaries = [b for b in boundaries if b != current]
        _set_log_boundaries(state, boundaries)
    else:
        indent = len(line) - len(line.lstrip())
        if (kind is None and re.match(r"\s*-(?:\s|$)", line)
                and state[1] and state[1][-1][0] == indent
                and state[1][-1][1].startswith(_PROSE_SEQUENCE_PARENT)):
            current_identity = _scope_identity(state)
            state[10][current_identity] = state[10].get(current_identity, 0) + 1
        _set_log_boundaries(state, _active_log_boundaries(state))
        in_setting_scope = ((confirmed_scopes is not None and not state[8]
                             and (_scope_identity(state), state[7]) in confirmed_scopes)
                            or (provisional_settings and not state[8] and bool(state[0] or state[1])))
        in_yaml_scope = _confirmed_yaml_mapping_scope(state, confirmed_scopes)
        in_code_scope = any(name.startswith(("fn ", "cls ")) for _indent, name in state[1])
        ini_semicolon = bool(state[0] and not state[1])
        if kind == "yamlscalar":
            pass
        elif kind == "str":
            if not in_string:
                m = cast(Match[str], _ASSIGN_RE.match(line))
                severity_log = bool(m and not _comment_only_value(m)
                                    and _severity_log_assignment(
                                        m, in_setting_scope, in_code_scope=in_code_scope,
                                        opens_multiline=True, ini_semicolon=ini_semicolon,
                                        in_yaml_scope=in_yaml_scope))
                if severity_log and (state[0] or state[1]):
                    boundaries = _active_log_boundaries(state)
                    current = _scope_identity(state)
                    if current not in boundaries:
                        boundaries.append(current)
                    _set_log_boundaries(state, boundaries)
                if not (m and not _comment_only_value(m)
                        and not severity_log
                        and not _spaced_equals_event(m, line, True)):
                    state[7] = None
        elif stripped.startswith(("#", ";")):
            pass
        else:
            m = cast(Match[str], _ASSIGN_RE.match(line))
            if kind != "fence" and m is not None and _severity_log_assignment(
                    m, in_setting_scope, in_code_scope=in_code_scope,
                    ini_semicolon=ini_semicolon, in_yaml_scope=in_yaml_scope):
                if state[0] or state[1]:
                    boundaries = _active_log_boundaries(state)
                    current = _scope_identity(state)
                    if current not in boundaries:
                        boundaries.append(current)
                    _set_log_boundaries(state, boundaries)
                state[7] = None
            elif kind is not None or m is None or _spaced_equals_event(m, line, True):
                state[7] = None
    return cast(bool, state[7])

def _comment_only_value(m: Match[str]) -> bool:
    val = m["val"].lstrip()
    return val.startswith("#") or (val.startswith(";") and m["op"] == "=")












def _confirmed_settings_scopes_uncached(texts: Any) -> set[tuple[Any, ...]]:
    """Contiguous scopes containing independent, unambiguous settings."""
    texts = list(texts)
    yaml_values: dict[tuple[Any, ...], dict[str, set[str]]] = {}
    scan_state: list[Any] = ["", [], {}]
    scan_evidence_scopes: set[tuple[Any, ...]] = set()
    for text in texts:
        for line in (text or "").split("\n"):
            if not line.strip():
                continue
            scan_in_string = len(scan_state) > 5 and scan_state[5] is not None
            kind = _advance(scan_state, line)
            scan_identity = _scope_identity(scan_state)
            scan_segment_before = scan_state[7] if len(scan_state) > 7 else None
            scan_evidence = (scan_identity, scan_segment_before) in scan_evidence_scopes
            scan_segment = _config_segment(scan_state, line, kind, scan_in_string,
                                           provisional_settings=scan_evidence)
            m = cast(Match[str], _ASSIGN_RE.match(line))
            if (kind not in {"fence", "yamlscalar"} and not scan_in_string and m and m["op"] == ":"
                    and scan_state[0] != _FENCED_SCOPE
                    and not _TQ_DELIM_RE.search(m["val"])
                    and _unambiguous_setting_line(m, line) and not _comment_only_value(m)
                    and not _operational_reading_key(m["key"])
                    and not _spaced_equals_event(m, line, True)
                    and (_distinctive_key(m["key"], m["op"])
                         or ((not scan_state[0] or scan_state[1]) and _yaml_block_scalar_header(m)))):
                identity = _scope_identity(scan_state)
                occurrence = scan_state[10].get(identity, 1) if len(scan_state) > 10 else 1
                scope = (identity, scan_segment, occurrence)
                yaml_values.setdefault(scope, {}).setdefault(m["key"], set()).add(_norm_assign_value(m["val"]))
                scan_evidence_scopes.add((identity, scan_segment))
    yaml_single_key_counts = {
        scope: sum(1 for values in by_key.values() if len(values) == 1)
        for scope, by_key in yaml_values.items()
    }
    state: list[Any] = ["", [], {}]
    out: set[tuple[Any, ...]] = set()
    pending_multiline: tuple[Any, ...] | None = None
    for text in texts:
        for line in (text or "").split("\n"):
            if not line.strip():
                continue
            in_string = len(state) > 5 and state[5] is not None
            kind = _advance(state, line)
            identity_before = _scope_identity(state)
            segment_before = state[7] if len(state) > 7 else None
            settings_evidence_seen = (identity_before, segment_before) in out
            m = cast(Match[str], _ASSIGN_RE.match(line))
            segment = _config_segment(state, line, kind, in_string,
                                      provisional_settings=settings_evidence_seen)
            settings_evidence = bool(
                m and _unambiguous_setting_line(m, line) and not _comment_only_value(m)
                and _independent_settings_key(m, not state[0] or bool(state[1]))
                and not _spaced_equals_event(m, line, True)
                and (_distinctive_key(m["key"], m["op"])
                     or ((not state[0] or state[1]) and _yaml_block_scalar_header(m)))
                and state[0] != _FENCED_SCOPE and kind != "yamlscalar" and segment is not None
                and (state[0] or state[1]) and not _in_prose_sequence(state)
            )
            if kind == "str":
                if in_string:
                    if len(state) > 5 and state[5] is None and pending_multiline is not None:
                        identity, pending_segment, occurrence = pending_multiline
                        out.add((identity, pending_segment))
                        if identity[1]:
                            out.add(("yamlseq", identity[0], identity[1], occurrence))
                        pending_multiline = None
                elif settings_evidence:
                    identity = _scope_identity(state)
                    occurrence = state[10].get(identity, 1) if len(state) > 10 else 1
                    pending_multiline = (identity, segment, occurrence)
                continue
            if settings_evidence:
                identity = _scope_identity(state)
                occurrence = state[10].get(identity, 1) if len(state) > 10 else 1
                if m["op"] == ":":
                    # One colon-form row is also a common log field shape, and nested
                    # colon headings can be log structure too. Only distinct scalar keys
                    # in the same contiguous mapping occurrence — not repeated readings
                    # of one key — prove the mapping strongly enough to admit the
                    # boolean-setting exception.
                    corroborated = yaml_single_key_counts.get((identity, segment, occurrence), 0) >= 2
                    if corroborated:
                        out.add(("yamlmap", identity, segment))
                # Singular unambiguous evidence still confirms the scope for ordinary
                # settings tracking: INI sections use it for spaced options, and YAML
                # mappings use it to restore indentless sequence parents. The stricter
                # corroboration gate above is only for boolean severity rows.
                out.add((identity, segment))
                if identity[1] and len(state) > 10:
                    out.add(("yamlseq", identity[0], identity[1], occurrence))
    return out


def _confirmed_settings_scopes(texts: Any) -> set[tuple[Any, ...]]:
    key = tuple(texts)
    return set(_scan_cached("confirmed", key, lambda: _confirmed_settings_scopes_uncached(key)))


def _assignments_tracked(text: str, state: list[Any], minted: list[tuple[Any, ...]] | None = None,
                        confirmed_scopes: set[tuple[Any, ...]] | None = None,
                        presence: dict[str, set[str]] | None = None) -> dict[str, str]:
    """Like ``_assignments`` but the scope walk lives in the caller's
    ``state`` = ``[section, parents, arrays, fence]``, so a header in an
    earlier block scopes this block's settings the way it does in the
    document. ``minted``, when given, collects each scope element the
    text's own headers define: ``('sec', name)`` or ``('par', name)``.
    ``presence`` collects scoped assignment-shaped rows even when a log
    boundary keeps them out of the value map, preserving cross-section
    ambiguity for unscoped-namesake matching."""
    out: dict[str, str] = {}
    positive_settings = _positive_settings_context(text)
    for line in (text or "").split("\n"):
        if not line.strip():
            continue
        in_string = len(state) > 5 and state[5] is not None
        kind = _advance(state, line, confirmed_scopes)
        segment = _config_segment(state, line, kind, in_string, confirmed_scopes)
        if kind:
            if minted is not None and kind == "ini":
                minted.append(("sec", state[0], line))
            elif minted is not None and kind == "yaml":
                occurrence = 1
                path = tuple(p for _indent, p in state[1])
                occurrences = ()
                if len(state) > 10:
                    occurrence = state[10].get(_scope_identity(state), 1)
                    occurrences = tuple(
                        state[10].get((state[0], path[:index + 1]), 1)
                        for index in range(len(path))
                    )
                minted.append(("par", state[1][-1][1], line, occurrence, path, occurrences))
            continue
        if (minted is not None and re.match(r"\s*-(?:\s|$)", line)
                and state[1] and state[1][-1][1].startswith(_PROSE_SEQUENCE_PARENT)):
            path = tuple(p for _indent, p in state[1])
            occurrences = tuple(
                state[10].get((state[0], path[:index + 1]), 1)
                for index in range(len(path))
            ) if len(state) > 10 else ()
            occurrence = state[10].get(_scope_identity(state), 1) if len(state) > 10 else 1
            minted.append(("par", state[1][-1][1], line, occurrence, path, occurrences))
        m = cast(Match[str], _ASSIGN_RE.match(line))
        # A comment-only value (``key = ; note``) is not an assignment —
        # two such lines differ only in their comment text and must never
        # read as a value being redefined. ``;`` only opens a comment after
        # ``=`` (INI): YAML has no ``;`` comment, so ``key: ;`` assigns the
        # scalar ``;``.
        val = m["val"].lstrip() if m else ""
        comment_val = val.startswith("#") or (val.startswith(";") and m["op"] == "=")
        scoped = bool((state[0] and state[0] != _FENCED_SCOPE) or state[1])
        in_setting_scope = (scoped and (_scope_identity(state), segment) in confirmed_scopes
                            if confirmed_scopes is not None else positive_settings and scoped)
        assignment_shape = bool(m and not comment_val
                                and _distinctive_key(m["key"], m["op"])
                                and state[0] != _FENCED_SCOPE
                                and state[12] is None
                                and not _in_prose_sequence(state))
        value_shape = bool(assignment_shape
                           and not _spaced_equals_event(m, line, in_setting_scope))
        # Path components can themselves contain `/` (`api/targets:`), so
        # join them with another impossible-in-source control separator.
        par = "\x1e".join(p for _i, p in state[1])
        parent = (state[0] + "/" + par) if state[0] and par else (state[0] or par)
        if len(state) > 10 and state[1]:
            occurrence = state[10].get(_scope_identity(state), 1)
            if occurrence > 1:
                parent += "yaml" + str(occurrence)
        if assignment_shape and parent and presence is not None:
            base = m["key"] + "|" + m["op"] + "|" + m["indent"]
            presence.setdefault(base, set()).add(parent)
        if len(state) > 8 and state[8]:
            continue
        if value_shape:
            if state[0] == _FENCED_SCOPE:
                continue
            # '\x1f' can never appear inside a key or a quoted table name
            # (TOML forbids control characters), so a literal key like
            # ``a/b`` or a quoted name like ``"a\xa7b"`` can't collide the
            # way a "/" or "\xa7" separator allowed.
            # The operator and the key's own casing stay in the scoped key:
            # TOML/YAML keys are case-sensitive, so ``CACHE_TTL`` and
            # ``cache_ttl`` are DISTINCT settings, and a YAML ``k: v`` must
            # never read as the TOML-style ``k = v`` being redefined.
            scoped_key = (
                (parent + "\x1f" if parent else "")
                + m["key"] + "|" + m["op"] + "|" + m["indent"]
            )
            out[scoped_key] = _norm_assign_value(m["val"])
    return out


def _assignments_uncached(text: str) -> dict[str, str]:
    """``key|indent → value`` for each distinctive assignment line in
    ``text`` (the last assignment within the text wins). Indent is part of
    the key so a nested YAML/INI setting never collides with a same-named
    one at another level (``email.on_failure`` vs ``irc.on_failure``)."""
    return _assignments_tracked(text, ["", [], {}])


def _assignments(text: str) -> dict[str, str]:
    if len(text) <= 512:
        return dict(_scan_cached("assignments", text, lambda: _assignments_uncached(text)))
    return _assignments_uncached(text)

def _scope_state(scope: tuple[Any, ...]) -> list[Any]:
    """A fresh ``[section, parents, arrays, fence, opener]`` walk from a
    recorded scope — or the empty document start. A fence scope resumes
    inside the fence: later lines are still documentation, not settings."""
    if scope and scope[0] == _FENCED_SCOPE:
        opener = scope[1][0] if len(scope) > 1 and scope[1] else "```"
        marker = re.match(r"(`{3,}|~{3,})", opener.lstrip())
        return [_FENCED_SCOPE, [], {}, marker.group(0) if marker else "```", opener]
    state = [scope[0], list(scope[1]), {}] if scope else ["", [], {}]
    if scope and len(scope) > 2:
        _config_segment_state(state)
        state[6] = scope[2] if scope[2] is not None else 0
        state[7] = scope[2]
        if len(scope) > 3:
            state[8] = bool(scope[3])
        if len(scope) > 4:
            state[9] = scope[4]
        elif state[8]:
            state[9] = [_scope_identity(state)]
        if len(scope) > 5 and len(state) > 10:
            stored = scope[5]
            if isinstance(stored, tuple):
                names = tuple(p for _indent, p in cast(list[Any], state[1]))
                for index, count in enumerate(stored):
                    identity = (state[0], names[:index + 1])
                    cast(dict[Any, Any], state[10])[identity] = max(cast(dict[Any, Any], state[10]).get(identity, 0), count)
            else:
                identity = _scope_identity(state)
                cast(dict[Any, Any], state[10])[identity] = max(cast(dict[Any, Any], state[10]).get(identity, 0), stored)
    return state


def _document_scopes_uncached(text: str, confirmed_scopes: set[tuple[Any, ...]] | None = None) -> dict[str, tuple[Any, ...]]:
    """``line → (section, parents)`` for every significant line of a
    document — the scope it stands under, for seeding per-line
    comparisons. A repeated line normally keeps its last occurrence's scope,
    but an open pre-boundary assignment occurrence is preferred over a later
    log-closed echo."""
    if confirmed_scopes is None:
        confirmed_scopes = _confirmed_settings_scopes((text,))
    state: list[Any] = ["", [], {}]
    _config_segment_state(state)
    out: dict[str, tuple[Any, ...]] = {}
    occ_lists: dict[str, list[Any]] = {}
    for line, entry, special in _document_scope_walk(text, confirmed_scopes, state):
        if special is not None:
            occ_lists.setdefault(line, []).append(special)
            # A fence occurrence never clobbers a setting classification: the fence
            # scope exists to re-home fence-only lines, and a line that also appears
            # as a live assignment keeps the more informative classification.
            if line not in out:
                out[line] = special
            continue
        if entry is None:
            continue
        occ_lists.setdefault(line, []).append(entry[2])
        non_setting, log_closed = entry[0], entry[1]
        previous = out.get(line)
        if previous is not None and len(previous) > 3:
            if len(previous) > 6 and previous[6]:
                continue
            # A repeated exact line can be both a live assignment and a later
            # log echo. Prefer the open occurrence's whole scope: one
            # pre-boundary occurrence is enough evidence that the value really
            # was assigned in the live section, and its segment is the one
            # that proves it.
            if not non_setting and not previous[3] and log_closed:
                continue
        out[line] = entry[2]
    # Index 7 carries every occurrence's own scope tuple in document order. Positional
    # consumers read indices 0-6 exactly as before; the final filter uses the list to
    # resolve which occurrence a retained copy is when the literal line repeats.
    for line, occ_list in occ_lists.items():
        entry = out.get(line)
        if entry is None or len(entry) < 6:
            continue
        if len(entry) == 6:
            # pad the absent non-setting flag so the occurrence list always sits at
            # index 7 and index-6 truthiness keeps its meaning for positional readers
            entry = entry + (False,)
        out[line] = entry + (occ_list,)
    return out


def _document_scope_walk(text: str, confirmed_scopes: set[tuple[Any, ...]] | None, state: list[Any]) -> Any:
    """Yield ``(line, entry, fence_scope)`` per significant occurrence in document order.

    ``entry`` is ``(non_setting, log_closed, scope_tuple)`` for ordinary lines, ``None``
    for lines the classification skips; ``fence_scope`` carries the fence scope tuple for
    fence lines (with ``entry`` None). Sharing one walk keeps ``_document_scopes`` and
    ``_document_occurrences`` consistent by construction."""
    for line in (text or "").split("\n"):
        if not line.strip():
            continue
        prev_opener = state[4] if len(state) > 4 else None
        in_string = len(state) > 5 and state[5] is not None
        kind = _advance(state, line, confirmed_scopes)
        segment = _config_segment(state, line, kind, in_string, confirmed_scopes)
        if kind == "fence":
            yield line, None, (_FENCED_SCOPE, (prev_opener or line,))
            continue
        if kind and kind != "yamlscalar":
            continue
        non_setting = kind == "yamlscalar" or state[12] is not None
        log_closed = bool(len(state) > 8 and state[8])
        log_boundary = state[9] if len(state) > 9 else None
        parent_names = tuple(p for _indent, p in cast(list[Any], state[1]))
        occurrences = tuple(
            state[10].get((state[0], parent_names[:index + 1]), 1)
            for index in range(len(parent_names))
        ) if len(state) > 10 else ()
        scope_tuple = ((state[0], tuple(state[1]), segment, log_closed, log_boundary,
                        occurrences) + ((True,) if non_setting else ()))
        yield line, (non_setting, log_closed, scope_tuple), None


def _document_occurrences(text: str, confirmed_scopes: set[tuple[Any, ...]] | None = None) -> dict[str, list[Any]]:
    """``line → [scope tuples]`` for every occurrence of each significant line, in
    document order. The text-keyed ``_document_scopes`` collapse cannot distinguish a
    literal line that appears both inside a YAML example and as a live setting; this
    per-occurrence view lets the final filter use the original occurrence when the
    retained output identifies it, falling back to the collapsed classification only
    for ambiguous matches."""
    if confirmed_scopes is None:
        confirmed_scopes = _confirmed_settings_scopes((text,))
    state: list[Any] = ["", [], {}]
    _config_segment_state(state)
    out: dict[str, list[Any]] = {}
    for line, entry, special in _document_scope_walk(text, confirmed_scopes, state):
        if special is not None:
            out.setdefault(line, []).append(special)
            continue
        if entry is None:
            continue
        out.setdefault(line, []).append(entry[2])
    return out


def _document_scopes(text: str, confirmed_scopes: set[tuple[Any, ...]] | None = None) -> dict[str, tuple[Any, ...]]:
    key = (text, frozenset(confirmed_scopes) if confirmed_scopes is not None else None)
    return dict(_scan_cached("document", key, lambda: _document_scopes_uncached(text, confirmed_scopes)))


def _document_headers(text: str) -> dict[tuple[Any, ...], str]:
    """``(section, parents) scope → the literal header line that minted
    it`` — used to re-emit a section before a restored line that would
    otherwise land under whatever scope the extract happens to end in."""
    state: list[Any] = ["", [], {}]
    out: dict[tuple[Any, ...], str] = {}
    for line in (text or "").split("\n"):
        if not line.strip():
            continue
        kind = _advance(state, line)
        if kind == "fence" and state[3] is not None:
            out.setdefault((_FENCED_SCOPE, (line,)), line)
            continue
        if kind in ("ini", "yaml"):
            out[(state[0], tuple(p for _i, p in state[1]))] = line
    return out


def _end_scope(text: str) -> tuple[Any, ...]:
    """The ``(section, parents)`` scope a line appended to ``text`` would
    stand under."""
    state: list[Any] = ["", [], {}]
    for line in (text or "").split("\n"):
        if line.strip():
            _advance(state, line)
    return (state[0], tuple(p for _i, p in state[1]))


def _append_scoped(after: str, lines: list[str], scope_of: Any, headers: Any, emit: Any = None) -> str:
    """``after`` + restored ``lines``, re-emitting a line's section header
    first when its recorded scope differs from the running scope — a
    restored ``[database]`` setting must not read as a second value under
    the ``[cache]`` mapping the extract ends in.
    A fenced line goes back inside its own fence pair — a bare example
    reads as a live setting. A line scoped to a ``[[array]]`` element is
    NOT restored at all: re-emitting ``[[x]]`` mints a NEW entry, so the
    field would describe a phantom record. ``emit`` transforms each
    restored line before output (the floor's bounded render)."""
    if not lines:
        return after
    cur: Any = _end_scope(after)
    out_lines: list[str] = []
    for line in lines:
        scope = scope_of.get(line) if scope_of else None
        if scope and scope[0] == _FENCED_SCOPE:
            fence = headers.get(scope) or (
                scope[1][0] if len(scope) > 1 and scope[1] else "```"
            )
            # The closer is the opener's own marker run — an indented or
            # four-marker opener would otherwise emit a three-marker tail
            # that never closes the fence.
            marker = re.match(r"(`{3,}|~{3,})", fence.lstrip())
            out_lines.extend([fence, emit(line) if emit else line,
                              marker.group(0) if marker else "```"])
            cur = scope
            continue
        if scope and "\x1f" in scope[0]:
            continue
        base_scope = scope[:2] if scope else scope
        if scope and base_scope != cur and headers.get(base_scope):
            out_lines.append(headers[base_scope])
        if scope:
            cur = base_scope
        out_lines.append(emit(line) if emit else line)
    if not out_lines:
        return after
    return after + "\n" + "\n".join(out_lines)


def _key_parts(scoped: str) -> tuple[str, str]:
    """``(parent, basename|indent)`` of a scoped assignment key."""
    parent, sep, base = scoped.rpartition("\x1f")
    return (parent if sep else "", base)


def _scope_sets(kv_maps: Any) -> dict[str, set[str]]:
    """``basename|indent → non-empty parents it appears under`` across the
    given assignment maps. A name scoped to at most ONE section may match
    an unscoped namesake (a split block lost its header); a name used in
    two or more sections is ambiguous and only matches its exact scope."""
    scopes: dict[str, set[str]] = {}
    for kv in kv_maps:
        for k in kv:
            parent, base = _key_parts(k)
            if parent:
                scopes.setdefault(base, set()).add(parent)
    return scopes


def _same_setting(k1: str, k2: str, scopes: dict[str, set[str]]) -> bool:
    if k1 == k2:
        return True
    b1 = _key_parts(k1)[1]
    return b1 == _key_parts(k2)[1] and len(scopes.get(b1, ())) <= 1


def _reassigns(newer: str, older: str, scopes: Any = None, confirmed_scopes: set[tuple[Any, ...]] | None=None) -> bool:
    """True when both texts assign the same distinctive key and ``newer``
    gives it a different value — a later definition superseding an earlier
    one (``connect_timeout_ms = 30000`` then ``connect_timeout_ms = 5000``).
    ``scopes`` seeds each side's document position — its ``(section,
    parents)`` from ``_document_scopes`` — so a same-named key in a
    DIFFERENT section is never read as this setting being redefined; a
    side whose scope is unknown compares unscoped, as before."""
    n_scope, o_scope = scopes or (None, None)
    if any(scope and len(scope) > 6 and scope[6] for scope in (n_scope, o_scope)):
        return False
    new_kv = _assignments_tracked(newer, _scope_state(cast(tuple[Any, ...], n_scope)), confirmed_scopes=confirmed_scopes)
    if not new_kv:
        return False
    old_kv = _assignments_tracked(older, _scope_state(cast(tuple[Any, ...], o_scope)), confirmed_scopes=confirmed_scopes)
    scopes = _scope_sets((new_kv, old_kv))
    return any(_same_setting(k_new, k, scopes) and new_kv[k_new] != v
               for k, v in old_kv.items()
               for k_new in new_kv)


def _content_terms(text: str) -> set[str]:
    return {
        t
        for t in (w.casefold() for w in _TOKEN_RE.findall(text or ""))
        if len(t) >= _MIN_CONTENT_TERM_LENGTH and t not in _STOP
    }


# Terms too generic to count toward supersession overlap. Without this,
# any long technical document shares >=2 of these with any other block
# and a stray " override" mention evicts the head block (v0.6.0 holdout
# regression: database-skill head lost because a postgres section said
# "permissions ... override").
_OVERLAP_STOP = frozenset(
    """
    access actual after already back bash before being between both build
    called change changes check code command config create created current
    default different does doing during error errors example failed file
    files first following from general given grant have here into issue
    just like line lines list local make memory method mode need needed
    needs next only other output over override permissions problem process
    provide read reading required right running same section service should
    since some start starting still such system table test that their them
    then there these they thing this those through time tool tools true
    under until update used user using value values want well were what
    when where which while will with within without work working would your
    """.split()
)


def _meaningful_overlap(newer_terms: set[str], older_terms: set[str]) -> bool:
    """Shared *distinctive* vocabulary — at least two terms that are not
    generic technical filler."""
    shared = newer_terms & older_terms
    distinctive = {t for t in shared if t not in _OVERLAP_STOP}
    return len(distinctive) >= 2


def _line_scopes_uncached(
    text: str,
    line_headers: dict[str, str] | None = None,
) -> dict[str, str]:
    """Each line's containing config section (``""`` at top level): the
    INI/TOML section name or the YAML parent path — the same walk
    ``_assignments`` performs. Lines checked in isolation lose their
    section, so ``[a] k = v1`` and ``[b] k = v2`` must never read as one
    setting being reassigned.

    A repeated line keeps the LAST occurrence's scope, the same
    convention ``orig_index`` uses for positions — first and last
    occurrences disagreeing would attribute a line to the wrong section.
    ``line_headers`` optionally receives ``line → header line`` — the
    exact header text that opened THIS line's INI/TOML section, so
    case-distinct tables (``[Foo]`` vs ``[foo]``) never borrow each
    other's name."""
    scopes: dict[str, str] = {}
    section = ""
    cur_header = ""
    parents: list[tuple[int, str]] = []
    tq: str | None = None
    for line in (text or "").split("\n"):
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip())
        if tq is not None:
            # A line inside a triple-quoted string keeps the enclosing
            # scope — a flush-left docstring line is not a dedent.
            scopes[line] = section or "/".join(p for _i, p in parents)
            tq = _triple_state(tq, line)
            continue
        code = _code_part(line)
        if _TQ_DELIM_RE.search(code) and _triple_state(None, code) is not None:
            scopes[line] = section or "/".join(p for _i, p in parents)
            # The opener line itself is a live statement (`v = """` is an
            # assignment under its section) — record its header so a
            # restored opener re-emits the section it belongs to. Lines
            # INSIDE the string stay content and skip the map.
            if line_headers is not None and section:
                line_headers[line] = cur_header
            tq = _triple_state(None, code)
            continue
        fm = _FUNC_DEF_RE.match(line)
        if fm is not None:
            # Function-local scope: a same-named local in another
            # function is a different setting. The scope stacks on the
            # indent parents the way a YAML parent does — a dedented
            # line ends it, a method stays under its class, and the
            # name keeps its case.
            while parents and parents[-1][0] >= indent:
                parents.pop()
            scopes[line] = section or "/".join(p for _i, p in parents)
            cur_header = ""
            kw = " ".join(fm.group("kind").split())
            kind = "cls" if kw == "class" else "fn " + kw
            parents.append((indent, kind + " " + fm.group("fn")))
            continue
        pm = _PARENT_RE.match(line[:_MAX_HEADER_LINE])
        if pm and len(line) > _MAX_HEADER_LINE:
            tail = line[_MAX_HEADER_LINE:]
            if line[_MAX_HEADER_LINE - 1] == "]":
                tail = tail.lstrip("]")
            tail = tail.lstrip(" \t\r")
            body = line[pm.end("ini" if pm["ini"] is not None else "yaml"):_MAX_HEADER_LINE]
            if not (tail == "" or tail[0] in "#;" or "#" in body or ";" in body):
                pm = None
        if pm and pm["ini"] is not None:
            ini = pm["ini"].strip()
            if ini[:1] in "\"'" and ini[-1:] == ini[:1] and ini[1:-1] and "." not in ini[1:-1]:
                section = ini[1:-1].casefold()
            else:
                section = ini if ini[:1] in "\"'" else ini.casefold()
            parents.clear()
            cur_header = line
            scopes[line] = ""
            if line_headers is not None:
                # A header maps to itself so empty sections still count as
                # section heads — and so a restored header re-owns its place.
                line_headers[line] = line
            continue
        while parents and parents[-1][0] >= indent:
            parents.pop()
        if pm:
            section = ""
            cur_header = ""
            parents.append((indent, pm["yaml"].casefold()))
            scopes[line] = ""
            continue
        par = "/".join(p for _i, p in parents)
        scopes[line] = (section + "/" + par) if section and par else (section or par)
        if line_headers is not None and section:
            line_headers[line] = cur_header
    return scopes


def _line_scopes_cached_parts(text: str) -> Any:
    headers: dict[str, str] = {}
    scopes = _line_scopes_uncached(text, headers)
    return scopes, headers


def _line_scopes(text: str, line_headers: dict[str, str] | None = None) -> dict[str, str]:
    scopes, headers = _scan_cached("line", text, lambda: _line_scopes_cached_parts(text))
    if line_headers is not None:
        line_headers.update(headers)
    return dict(scopes)


def _supersedes(
    newer: str,
    older: str,
    *,
    newer_is_later: bool | None = True,
    scopes: Any = None,
    newer_scope: str | None = None,
    older_scope: str | None = None,
    confirmed_scopes: set[tuple[Any, ...]] | None=None,
) -> bool:
    """True when `newer` explicitly marks `older` stale.

    Conservative by design: requires an explicit staleness/override marker
    in the newer block ("is now", "obsolete", "override", "no longer", …).
    A newer date alone — even with neutral "note:" framing — never evicts,
    because a note that merely mentions the topic is not a correction.
    Either way it also requires shared content vocabulary between the two
    blocks, so unrelated lines never evict each other.
    """
    # Source order gates BOTH paths: a block standing earlier in the input
    # can never mark a later one stale — otherwise a kept stale line that
    # mentions "override" would veto restoring the current one.
    # ``newer_is_later`` is tri-state: ``False`` (known earlier) vetoes every
    # path; ``None`` (position unknown — e.g. a line inside a JSON envelope)
    # still permits the prose-marker path but not a bare reassignment, which
    # is directionless without known order. ``newer_scope``/``older_scope``
    # carry each line's config section when known: same-named keys under
    # different sections are different settings and never reassign.
    if newer_is_later is False:
        return False
    n_low = newer.casefold()
    if not any(m in n_low for m in _SUPERSESSION_MARKERS):
        # Reassignment of a distinctive key to a different value is its own
        # explicit override — no prose marker needed. Unlike a prose marker,
        # reassignment carries no direction of its own: ``k = v1`` and
        # ``k = v2`` are symmetric. Only a KNOWN-later block may supersede —
        # a surviving stale value must not veto restoring the current one.
        if newer_is_later is not True:
            return False
        if (
            newer_scope is not None
            and older_scope is not None
            and newer_scope != older_scope
        ):
            return False
        return _reassigns(newer, older, scopes=scopes, confirmed_scopes=confirmed_scopes)

    # Content overlap: at least two *distinctive* (non-filler) terms shared.
    return _meaningful_overlap(_content_terms(newer), _content_terms(older))


# Supersession targets compact fact lines ("config: X is 30s" vs "X is now
# 5s"). Two large prose/JSON blocks always share enough vocabulary, so the
# signal is meaningless above this size — never prune a big block because
# another big block says "override" somewhere (v0.6.0 holdout regression).
_MAX_SUPERSESSION_TOKENS = 120


def _pure_assignments(text: str, scope: Any = None, confirmed_scopes: set[tuple[Any, ...]] | None = None,
                       start_segment_state: tuple[int, int | None, bool] | tuple[int, int | None] | None = None,
                       start_string_state: str | None = None,
                       start_parser_state: tuple[Any, ...] = (),
                       allow_comments: bool = False) -> bool:
    """Every non-blank line is a section header or a recognised assignment —
    a block mixing stale settings with notes/comments is NOT pure, so
    supersession keeps it rather than deleting content it never analysed.
    A block holding a multiline ``\"\"\"``/``'''`` value is not pure either:
    its string lines are unanalysed content, and approving the block for
    deletion can strand half a value (an opener without its closer).

    ``allow_comments`` is only for the marker-scope guard, where comments do
    not carry deletable content; the deletion-safety caller keeps comments
    disqualifying so a stale block containing commentary is never dropped."""
    if start_string_state is not None:
        return False
    state = _scope_state(scope)
    _config_segment_state(state)
    if len(start_parser_state) > 3:
        state[11], state[12] = start_parser_state[2:4]
    if start_segment_state is not None:
        state[6], state[7] = start_segment_state[:2]
        if len(start_segment_state) > 2:
            state[8] = start_segment_state[2]
        if len(start_segment_state) > 3:
            state[9] = start_segment_state[3]
        elif state[8]:
            state[9] = [_scope_identity(state)]
    positive_settings = _positive_settings_context(text)
    for line in (text or "").split("\n"):
        s = line.strip()
        if not s:
            continue
        in_string = len(state) > 5 and state[5] is not None
        kind = _advance(state, line, confirmed_scopes)
        segment = _config_segment(state, line, kind, in_string, confirmed_scopes)
        code = _code_part(line)
        if allow_comments and not in_string and kind != "yamlscalar" and not code.strip():
            continue
        if _TQ_DELIM_RE.search(code) and _triple_state(None, code) is not None:
            return False
        if len(line) <= _MAX_HEADER_LINE and _PARENT_RE.match(line):
            continue
        if kind in {"ini", "yaml"}:
            continue
        if kind == "yamlscalar":
            return False
        parse_line = code.rstrip() if allow_comments else line
        m = cast(Match[str], _ASSIGN_RE.match(parse_line))
        scoped = bool((state[0] and state[0] != _FENCED_SCOPE) or state[1])
        in_setting_scope = (scoped and (_scope_identity(state), segment) in confirmed_scopes
                            if confirmed_scopes is not None else positive_settings and scoped)
        if len(state) > 8 and state[8]:
            return False
        if m and (state[12] is not None or _in_prose_sequence(state)):
            return False
        if m and not _spaced_equals_event(m, parse_line, in_setting_scope) \
                and not m["val"].lstrip().startswith(("#", ";")) \
                and _distinctive_key(m["key"], m["op"]):
            continue
        return False
    return True


def _same_named_scope(first: tuple[Any, ...], second: tuple[Any, ...]) -> bool:
    """Same configuration scope identity, ignoring occurrence generation."""
    if first[0] != second[0]:
        return False
    if first[0] == "sec":
        return cast(bool, first[1] == second[1])
    if len(first) > 4 and len(second) > 4:
        if first[4] != second[4]:
            return False
        return True
    return cast(bool, first[1] == second[1])


def _yaml_scope_depends(parents: tuple[Any, ...], occurrences: tuple[Any, ...], element: tuple[Any, ...],
                        state: list[Any] | None = None) -> bool:
    """True when a YAML parent stack is inside ``element``'s exact scope."""
    if len(element) > 5:
        target_path = element[4]
        target_occurrences = element[5]
        path = tuple(p for _indent, p in parents)
        if path[:len(target_path)] != target_path:
            return False
        if not target_occurrences:
            return True
        if state is not None and len(state) > 10:
            for index, expected in enumerate(target_occurrences):
                identity = (state[0], target_path[:index + 1])
                if state[10].get(identity, 1) != expected:
                    return False
            return True
        return (len(occurrences) < len(target_occurrences)
                or occurrences[:len(target_occurrences)] == target_occurrences)
    return any(p == element[1]
               and (len(element) < 4 or len(occurrences) <= index
                    or occurrences[index] == element[3])
               for index, (_i, p) in enumerate(parents))


def _entry_scope_state(entry: tuple[Any, ...], segment: tuple[Any, ...], in_string: str | None,
                       parser_state: tuple[Any, ...]) -> list[Any]:
    """Reconstruct the parser state captured at a scored block boundary."""
    state = [entry[0], list(entry[1]), {}, parser_state[0], parser_state[1], in_string]
    _config_segment_state(state)
    if len(parser_state) > 2:
        state[11] = parser_state[2]
    if len(parser_state) > 3:
        state[12] = parser_state[3]
    state[6] = segment[0]
    state[7] = segment[1]
    state[8] = bool(segment[2])
    state[9] = copy.deepcopy(segment[3]) if len(segment) > 3 else None
    names = tuple(p for _indent, p in cast(list[Any], state[1]))
    if len(entry) > 2:
        for index, count in enumerate(entry[2]):
            state[10][(state[0], names[:index + 1])] = count
    return state


def _dependency_entry(entry: tuple[Any, ...], text: str, segment: tuple[Any, ...], in_string: str | None,
                      parser_state: tuple[Any, ...], confirmed_scopes: set[tuple[Any, ...]] | None=None) -> tuple[Any, ...]:
    """Scope after the block's first content line, for dependency tests.

    ``enters`` intentionally records the state before the block. At an
    indentless-sequence boundary that pre-state still contains the mapping
    key the first dash may either keep (confirmed YAML) or pop (mixed text).
    """
    state = _entry_scope_state(entry, segment, in_string, parser_state)
    for line in (text or "").split("\n"):
        stripped = line.strip()
        if not stripped:
            continue
        kind = _advance(state, line, confirmed_scopes)
        _config_segment(state, line, kind, in_string)
        if stripped.startswith(("#", ";")):
            continue
        break
    names = tuple(p for _indent, p in cast(list[Any], state[1]))
    occurrences = tuple(
        state[10].get((state[0], names[:index + 1]), 1)
        for index in range(len(names))
    ) if len(state) > 10 else ()
    return (state[0], tuple(state[1]), occurrences)


def _has_uncertain_sequence_assignment(text: str, entry: tuple[Any, ...], segment: tuple[Any, ...],
                                       in_string: str | None, parser_state: tuple[Any, ...],
                                       confirmed_scopes: set[tuple[Any, ...]] | None=None) -> bool:
    """True when assignment-shaped rows occur inside an uncertain bullet scope."""
    state = _entry_scope_state(entry, segment, in_string, parser_state)
    for line in (text or "").split("\n"):
        stripped = line.strip()
        if not stripped:
            continue
        line_in_string = len(state) > 5 and state[5] is not None
        kind = _advance(state, line, confirmed_scopes)
        _config_segment(state, line, kind, line_in_string)
        if stripped.startswith(("#", ";")):
            continue
        m = cast(Match[str], _ASSIGN_RE.match(line))
        if (m and _in_prose_sequence(state)
                and not _comment_only_value(m)
                and _distinctive_key(m["key"], m["op"])):
            return True
    return False


def _opens_with_header(text: str, element: tuple[Any, ...], scope_state: list[Any], opener: tuple[Any, ...],
                       confirmed_scopes: set[tuple[Any, ...]] | None=None) -> bool:
    """True when ``opener`` precedes content needing ``element``'s scope."""
    header = opener[2]
    header_code = _code_part(header).rstrip()
    state = copy.deepcopy(scope_state)

    def depends_on_element() -> bool:
        if element[0] == "sec":
            return cast(bool, state[0] == element[1])
        return _yaml_scope_depends(tuple(state[1]), (), element, state)

    for line in (text or "").split("\n"):
        if not line.strip():
            continue
        in_string = len(state) > 5 and state[5] is not None
        kind = _advance(state, line, confirmed_scopes)
        _config_segment(state, line, kind, in_string, confirmed_scopes)
        if kind:
            if opener[0] == "sec" and kind == "ini" and (
                state[0] == opener[1]
                or line == header
                or _code_part(line).rstrip() == header_code
            ):
                if opener[1] == element[1] or not depends_on_element():
                    return True
                continue
            if (kind == "yaml" and element[0] == "par" and len(element) > 5
                    and len(state[1]) > len(element[4])
                    and _yaml_scope_depends(tuple(state[1]), (), element, state)):
                return False
            if (opener[0] == "par" and kind == "yaml"
                    and (line == header or _code_part(line).rstrip() == header_code)
                    and (len(opener) < 5
                         or tuple(p for _indent, p in state[1]) == opener[4])):
                if _same_named_scope(opener, element) or not depends_on_element():
                    return True
                continue
            if (kind == "str" and not in_string
                    and _ASSIGN_RE.match(line) is not None
                    and depends_on_element()):
                return False
            continue
        if (element[0] == "par" and re.match(r"\s*-(?:\s|$)", line)
                and depends_on_element()):
            return False
        if _ASSIGN_RE.match(line) is not None and depends_on_element():
            return False
    return False


def apply_supersession(scored: list[dict[str, Any]], kept: set[int],
                       provenance_ids: set[int] | None = None) -> set[int]:
    """Drop kept blocks that a later kept block explicitly supersedes.

    Mutates and returns the caller's ``kept`` set. Runs after selection so
    it cannot rescue a
    distractor — it can only remove stale facts the selector already liked
    when a newer authoritative line survives too. A section header orphaned
    by a pruned block is queued on the first dependent block's
    ``emit_prefix`` — it renders beside the lines that need it rather than
    at the dead block's old position (which would mislabel intervening
    settings as belonging to the restored section).

    ``provenance_ids`` are dropped blocks a later recall pass may rescue;
    they receive sequence metadata only and are not retained by this pass.

    Performance: terms are tokenised once per block and an inverted
    term→id index proposes candidate pairs (shared vocabulary), so cost is
    near-linear in total tokens rather than O(k²) pair enumeration.
    """
    kept_ids = sorted(i for i in kept if isinstance(i, int) and 0 <= i < len(scored))

    # Blocks the decision cache drops BEFORE this analysis still need their
    # orphaned headers handled — a replayed 'drop' removes the stale block
    # before it can be seen here. They join the analysis as supersede-ees
    # only: a dropped block may not kill a kept one, but a kept block may
    # still mark it stale so its headers re-emit on the replay too. The
    # pair must run even when the cache left a single kept block — a lone
    # survivor still needs the section its frozen-dropped parent held.
    kept_set = set(kept_ids)
    frozen_dropped = {
        b["id"] for b in scored
        if isinstance(b.get("id"), int)
        and b.get("freeze_decision") == "drop"
        and b["id"] not in kept_set
    }
    extra_provenance_ids = {
        i for i in (provenance_ids or ())
        if isinstance(i, int) and 0 <= i < len(scored) and i not in kept_set
    }
    if not kept_set and not extra_provenance_ids:
        return kept
    # Plain code/prose cannot supersede or orphan a config section. Avoid the
    # document-wide reassignment walk unless some line can actually participate
    # in those semantics.
    has_work = False
    for block in scored:
        text = block.get("text", "")
        if not isinstance(text, str):
            continue
        lowered = text.casefold()
        if any(marker in lowered for marker in _SUPERSESSION_MARKERS):
            has_work = True
            break
        for line in text.split("\n"):
            m = cast(Match[str], _ASSIGN_RE.match(line))
            if ((m is not None and not _comment_only_value(m) and _distinctive_key(m["key"], m["op"]))
                    or _PARENT_RE.match(line[:_MAX_HEADER_LINE]) is not None
                    or re.match(r"\s*-(?:\s|$)", line) is not None):
                has_work = True
                break
        if has_work:
            break
    if not has_work:
        return kept
    analysis_ids = sorted(kept_set | frozen_dropped)
    dependency_ids = sorted(kept_set | extra_provenance_ids)
    text_ids = sorted(set(analysis_ids) | extra_provenance_ids)

    texts = {i: scored[i].get("text", "") for i in text_ids}
    texts = {i: text if isinstance(text, str) else "" for i, text in texts.items()}
    terms_by_id = {i: _content_terms(texts[i]) for i in analysis_ids}
    marker_ids = []
    for i in kept_ids:
        lowered = texts[i].casefold()
        if any(m in lowered for m in _SUPERSESSION_MARKERS):
            marker_ids.append(i)

    stale: set[int] = set()

    # Reassignment supersession: a later compact block that assigns a
    # distinctive key a different value supersedes the earlier block that
    # defined it — the last definition wins. Compactness is applied to both
    # sides exactly as for marker supersession. An earlier block falls only
    # when EVERY assignment it carries was superseded: supersession deletes
    # whole blocks, so a partially updated block keeps its line rather than
    # silently losing the unrelated settings beside the changed one.
    block_kv: dict[int, dict[str, str]] = {}
    # Scope walks the whole document, not one block: a header a blank line
    # split into the previous block ('[database]\n\nhost = a' packs as two)
    # still scopes the settings that follow it. Every scored block is
    # walked in order, kept or not — a dropped header scopes just the same.
    scope_state: list[Any] = ["", [], {}]
    confirmed_scopes = _confirmed_settings_scopes(
        scored[i].get("text", "") if isinstance(scored[i].get("text", ""), str) else ""
        for i in range(len(scored))
    )
    defines: dict[int, list[tuple[Any, ...]]] = {}
    assignment_presence: dict[str, set[str]] = {}
    enters: dict[int, tuple[Any, ...]] = {}
    segment_enters: dict[int, tuple[Any, ...]] = {}
    string_enters: dict[int, str | None] = {}
    parser_enters: dict[int, tuple[Any, ...]] = {}
    for i in range(len(scored)):
        text = scored[i].get("text", "")
        minted: list[tuple[Any, ...]] = []
        _config_segment_state(scope_state)
        parent_names = tuple(p for _indent, p in scope_state[1])
        parent_occurrences = tuple(
            scope_state[10].get((scope_state[0], parent_names[:index + 1]), 1)
            for index in range(len(parent_names))
        )
        enters[i] = (scope_state[0], tuple(scope_state[1]), parent_occurrences)
        segment_enters[i] = (scope_state[6], scope_state[7],
                             bool(len(scope_state) > 8 and scope_state[8]),
                             scope_state[9] if len(scope_state) > 9 else None)
        string_enters[i] = scope_state[5]
        parser_enters[i] = (scope_state[3] if len(scope_state) > 3 else None,
                            scope_state[4] if len(scope_state) > 4 else None,
                            scope_state[11] if len(scope_state) > 11 else None,
                            scope_state[12] if len(scope_state) > 12 else None)
        kv: dict[str, str] | None = _assignments_tracked(text if isinstance(text, str) else "", scope_state, minted,
                                  confirmed_scopes, assignment_presence)
        defines[i] = minted
        if i in kept_set or i in frozen_dropped:
            if len(terms_by_id.get(i, ())) <= _MAX_SUPERSESSION_TOKENS:
                block_kv[i] = cast(dict[str, str], kv)
    basename_index: dict[str, set[str]] = {}
    for kv in block_kv.values():
        for k in kv:
            basename_index.setdefault(_key_parts(k)[1], set()).add(k)
    scopes = _scope_sets(block_kv.values())
    for base, parents in assignment_presence.items():
        # A log boundary can hide a section's values without proving they were
        # telemetry; their shaped presence still makes unscoped matching ambiguous.
        scopes.setdefault(base, set()).update(parents)

    superseded_keys: dict[int, set[str]] = {}
    seen: dict[str, list[tuple[int, str, str]]] = {}
    for i in analysis_ids:
        kv = block_kv.get(i)
        if kv is None:
            continue
        for k, v in kv.items():
            if i in kept_set:
                for prev_id, prev_val, prev_key in seen.get(k, ()):
                    if prev_val != v:
                        superseded_keys.setdefault(prev_id, set()).add(prev_key)
                base = _key_parts(k)[1]
                if len(scopes.get(base, ())) <= 1:
                    for other_key in basename_index.get(base, ()):
                        if other_key == k:
                            continue
                        for prev_id, prev_val, prev_key in seen.get(other_key, ()):
                            if prev_val != v:
                                superseded_keys.setdefault(prev_id, set()).add(prev_key)
            seen.setdefault(k, []).append((i, v, k))
    for bid, keys in superseded_keys.items():
        if (keys and set(block_kv[bid]) <= keys
                and _pure_assignments(texts[bid], enters.get(bid), confirmed_scopes,
                                      segment_enters.get(bid), string_enters.get(bid),
                                      parser_enters[bid])):
            stale.add(bid)

    if marker_ids:
        # Inverted index over kept blocks (newer candidates included).
        postings: dict[str, list[int]] = {}
        for i in analysis_ids:
            if len(terms_by_id[i]) > _MAX_SUPERSESSION_TOKENS:
                continue
            for t in terms_by_id[i]:
                if t in _OVERLAP_STOP:
                    continue
                postings.setdefault(t, []).append(i)

        def _pure_section_scopes(bid: int) -> set[str] | None:
            kv = block_kv.get(bid)
            if not kv:
                return None
            # Comments carry no live setting, so allow them only in this
            # scope guard (never in the deletion-safety purity check above).
            # Scope identity is the raw parent spelling; mixed-format blocks
            # that happen to share a parent name are treated as one scope.
            if not _pure_assignments(
                texts[bid], enters.get(bid), confirmed_scopes,
                segment_enters.get(bid), string_enters.get(bid),
                parser_enters[bid], allow_comments=True,
            ):
                return None
            return {_key_parts(k)[0] for k in kv}

        for new_id in marker_ids:
            # Size guard: only compact blocks may act as supersessors or be
            # superseded — see _MAX_SUPERSESSION_TOKENS note above.
            if len(terms_by_id[new_id]) > _MAX_SUPERSESSION_TOKENS:
                continue
            n_terms = terms_by_id[new_id]
            if not n_terms:
                continue
            new_scopes = _pure_section_scopes(new_id)
            # Candidate older blocks: those sharing >=2 terms with new_id,
            # found by counting postings across this block's terms.
            counts: dict[int, int] = {}
            for t in n_terms:
                for other in postings.get(t, ()):
                    if other < new_id:
                        counts[other] = counts.get(other, 0) + 1
            for old_id, shared_n in counts.items():
                if old_id in stale or shared_n < 2:
                    continue
                # A pure config assignment whose value happens to contain a
                # marker word (e.g. ``override.internal``, ``disabled``) must
                # not bypass section scoping and evict a different section.
                if new_scopes and "" not in new_scopes:
                    old_scopes = _pure_section_scopes(old_id)
                    if old_scopes and "" not in old_scopes and new_scopes.isdisjoint(old_scopes):
                        continue
                stale.add(old_id)

    dependency_enters = {
        i: _dependency_entry(enters[i], texts[i], segment_enters[i],
                             string_enters[i], parser_enters[i], confirmed_scopes)
        for i in dependency_ids
        if i in texts and i in enters
        and (i in kept_set
             or re.search(r"(?m)^[ \t]*-(?:\s|$)", texts[i])
             or any(parent.startswith(_PROSE_SEQUENCE_PARENT)
                    for _indent, parent in enters[i][1]))
    }

    uncertain_sequence_blocks = {
        i for i in kept_ids
        if i in enters
        and (re.search(r"(?m)^[ \t]*-(?:\s|$)", texts[i])
             or any(parent.startswith(_PROSE_SEQUENCE_PARENT)
                    for _indent, parent in enters[i][1]))
        and _has_uncertain_sequence_assignment(
            texts[i], enters[i], segment_enters[i], string_enters[i],
            parser_enters[i], confirmed_scopes)
    }
    stale -= uncertain_sequence_blocks

    # A stale block still drops — but the scope elements it mints must not
    # go with it: '[database]\nctm = 30000' superseded by a later bare
    # 'ctm = 5000' leaves that line identified only by the dropped header.
    # Re-emit each orphaned element's header line at the top of the first
    # kept block that needed it, so the surviving value keeps its section.
    for bid in sorted(stale):
        for element in defines.get(bid, ()):
            first_dependent = next(
                (i for i in kept_ids
                 if i not in stale
                 and i > bid
                 and ((element[0] == "sec" and element[1] == enters[i][0])
                      or (element[0] == "par"
                          and _yaml_scope_depends(dependency_enters[i][1],
                                                  dependency_enters[i][2], element)))
                 and not any(_opens_with_header(
                     texts[i], element,
                     _entry_scope_state(enters[i], segment_enters[i], string_enters[i], parser_enters[i]),
                     existing, confirmed_scopes)
                     for existing in defines.get(i, ()))),
                None,
            )
            if first_dependent is None:
                continue
            if any(j in kept_ids and j not in stale and j != bid
                   and j < first_dependent
                   and element in defines.get(j, ()) for j in kept_ids):
                continue
            scored[first_dependent]["text"] = (
                element[2] + "\n" + scored[first_dependent].get("text", "")
            )
            defines.setdefault(first_dependent, []).append(element)
            # The prepend feeds downstream scoring only — ``_render`` emits
            # ``lines[start:end+1]``. The header rides on the dependent's
            # ``emit_prefix`` so it renders beside the lines that need it.
            # A nested scope ('[servers.tls]' minted after '[[servers]]'
            # in the same stale block) drags its ancestor headers too —
            # a bare subtable header would attach to the wrong array
            # element — while a header another surviving block already
            # mints is skipped like the element itself.
            prefix_lines = scored[first_dependent].setdefault("emit_prefix", [])
            for anc in defines.get(bid, ()):
                if anc is element:
                    break
                if anc[0] != element[0]:
                    continue
                if element[0] == "sec" and not (
                    element[1].startswith(anc[1] + "\x1f")
                    or element[1].startswith(anc[1] + ".")
                ):
                    continue
                if element[0] == "par":
                    if len(element) > 4 and len(anc) > 4:
                        if element[4][:len(anc[4])] != anc[4]:
                            continue
                    elif not any(
                        parent == anc[1] for _indent, parent in enters[first_dependent][1]
                    ):
                        continue
                if any(j in kept_ids and j not in stale and j != bid
                       and j < first_dependent
                       and anc in defines.get(j, ()) for j in kept_ids):
                    continue
                if anc[2] not in prefix_lines:
                    prefix_lines.append(anc[2])
            if element[2] not in prefix_lines:
                prefix_lines.append(element[2])

    if stale:
        kept -= stale

    provenance_by_key: dict[Any, Any] = {}
    for j, elements in defines.items():
        for element in elements:
            if element[0] == "par" and len(element) > 5:
                key = (element[1], element[4], element[5])
                provenance_by_key.setdefault(key, []).append((j, element))
    if provenance_by_key:
        unframed = set()
        for i in dependency_ids:
            if i not in dependency_enters or (i in kept_set and i not in kept):
                continue
            parents = dependency_enters[i][1]
            occurrences = dependency_enters[i][2]
            path = tuple(parent for _indent, parent in parents)
            if not any(parent.startswith(_PROSE_SEQUENCE_PARENT) for parent in path):
                continue
            chain = {}
            first_sequence = min(
                index for index, parent in enumerate(path)
                if parent.startswith(_PROSE_SEQUENCE_PARENT)
            )
            for index in range(first_sequence, len(path)):
                parent = path[index]
                key = (parent, path[:index + 1], occurrences[:index + 1])
                candidates = [
                    (j, element) for j, element in provenance_by_key.get(key, ())
                    if j < i and j not in stale
                ]
                if candidates:
                    chain[index] = max(candidates, key=lambda item: item[0])
            if first_sequence not in chain:
                continue
            if any(scored[j].get("trust_risk") for j, _element in chain.values()):
                scored[i]["sequence_unframed"] = True
                unframed.add(i)
                continue
            root = chain[first_sequence][1]
            group = ("sequence-provenance", root[4], root[5])
            for j, _element in chain.values():
                scored[j]["sequence_group"] = group
            scored[i]["sequence_group"] = group
            ordered_chain = [chain[index] for index in sorted(chain)]
            chain_targets = [j for j, _element in ordered_chain] + [i]
            for position, (j, element) in enumerate(ordered_chain):
                # A selected source line still supplies occurrence metadata to its
                # descendants: after omitted text the renderer must be able to repeat
                # that source even though it was originally kept. Carry the ancestor
                # chain on every later sequence row and let the renderer suppress it
                # while the original context is contiguous.
                for target in chain_targets[position + 1:]:
                    existing_prefix = scored[target].setdefault("sequence_prefix", [])
                    item = ((j, element[1], element[4], element[5]), element[2])
                    if item not in existing_prefix:
                        existing_prefix.append(item)
        kept -= unframed
    return kept
