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
    r"\s*[:=]\s*(?P<ivq>[\"'])?(?:[+-]?0+(?:\.0+)?(?:[eE][+-]?\d+)?(?![\w]|\.\d)(?(ivq)(?P=ivq))|(?:false|null)(?(ivq)(?P=ivq))(?![\w]|\.\d))\s*,?"
)
_OUTCOME_INERT_ERROR_COUNT_PLAIN_RE = re.compile(
    r"(?i)(?<![\w])(?P<kq>[\"'])?(?:\w+[_.-])?(?:errors?|warnings?|failures?|failed|exceptions?)[\"']?"
    r"\s*[:=]\s*(?P<ivq>[\"'])?(?:[+-]?0+(?:\.0+)?(?:[eE][+-]?\d+)?(?![\w]|\.\d)(?(ivq)(?P=ivq))|(?:false|null)(?(ivq)(?P=ivq))(?=\s*$|\s+#))\s*,?"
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


def _outcome_structure_map(ln: str) -> "tuple[bytearray, bytearray, bytearray]":
    """Per-position flags for confirmed JSON-object and XML-tag containment from
    one forward pass plus one backward pass, so each inert-count match is decided
    in constant time. Scanning is quote-aware inside structures: quoted ``>``,
    ``{`` and ``}`` characters carry no structural meaning. Containment is only
    confirmed when the object or tag actually closes after the position; when the
    boundary is uncertain the flags stay unset and the plain-log rules apply."""
    n = len(ln)
    depth_at = [0] * (n + 1)
    kind_at = bytearray(n + 1)
    tag_at = bytearray(n + 1)
    quoted_at = bytearray(n + 1)
    closes_tag = bytearray(n + 1)
    depth = 0
    stack: "list[str]" = []
    tag = False
    quote = ""
    xmltext = False
    i = 0
    while i < n:
        ch = ln[i]
        depth_at[i] = depth
        kind_at[i] = ord(stack[-1]) if stack else 0
        tag_at[i] = 1 if tag else 0
        quoted_at[i] = 1 if quote else 0
        if quote:
            if (
                ch == "\\"
                and not tag
                and i + 1 < n
                and (
                    quote == '"'
                    or (quote == "'" and ln[i + 1] == "'" and i + 2 < n and (ln[i + 2].isalnum() or ln[i + 2] == "_"))
                )
            ):
                depth_at[i + 1] = depth
                kind_at[i + 1] = kind_at[i]
                tag_at[i + 1] = tag_at[i]
                quoted_at[i + 1] = 1
                i += 2
                continue
            if ch == quote:
                quote = ""
        elif tag:
            if ch in "\"'":
                quote = ch
            elif ch == ">":
                tag = False
                closes_tag[i] = 1
                xmltext = True
        elif ch == "<" and i + 1 < n and ln[i + 1] == "!":
            xmltext = False
            if ln.startswith("<!--", i):
                close = ln.find("-->", i + 4)
                jump = close + 3 if close != -1 else n
            elif ln.startswith("<![CDATA[", i):
                close = ln.find("]]>", i + 9)
                jump = close + 3 if close != -1 else n
            else:
                j = i + 2
                dquote = ""
                subset = 0
                jump = n
                while j < n:
                    c2 = ln[j]
                    if dquote:
                        if c2 == dquote:
                            dquote = ""
                    elif ln.startswith("<!--", j):
                        close = ln.find("-->", j + 4)
                        if close == -1:
                            break
                        j = close + 3
                        continue
                    elif ln.startswith("<?", j):
                        close = ln.find("?>", j + 2)
                        if close == -1:
                            break
                        j = close + 2
                        continue
                    elif c2 in "\"'":
                        dquote = c2
                    elif c2 == "[":
                        subset += 1
                    elif c2 == "]":
                        subset = max(0, subset - 1)
                    elif c2 == ">" and subset == 0:
                        jump = j + 1
                        break
                    j += 1
            for k in range(i + 1, jump):
                depth_at[k] = depth
                kind_at[k] = kind_at[i]
                tag_at[k] = tag_at[i]
                quoted_at[k] = quoted_at[i]
            i = jump
            continue
        elif ch == '"' or (ch == "'" and depth > 0):
            quote = ch
        elif ch in "{[":
            structural = not xmltext
            if xmltext and i > 0 and ln[i - 1] == ">":
                if not closes_tag[i - 1]:
                    structural = True
                else:
                    j2 = i + 1
                    while j2 < n and ln[j2] in " \t":
                        j2 += 1
                    structural = j2 < n and ln[j2] == '"'
            if structural:
                stack.append(ch)
                depth = len(stack)
        elif ch in "}]":
            if stack and stack[-1] == ("{" if ch == "}" else "["):
                stack.pop()
            depth = len(stack)
        elif ch == "<" and ln.startswith("<?", i):
            xmltext = False
            close = ln.find("?>", i + 2)
            jump = close + 2 if close != -1 else n
            for k in range(i + 1, jump):
                depth_at[k] = depth
                kind_at[k] = kind_at[i]
                tag_at[k] = tag_at[i]
                quoted_at[k] = quoted_at[i]
            i = jump
            continue
        elif ch == "<" and depth == 0 and i + 1 < n and (ln[i + 1].isalpha() or ln[i + 1] == "_"):
            xmltext = False
            tag = True
        i += 1
    depth_at[n] = depth
    in_brace = bytearray(n + 1)
    in_tag = bytearray(n + 1)
    min_future = depth_at[n]
    tag_close_later = False
    for i in range(n - 1, -1, -1):
        if quoted_at[i]:
            continue
        if depth_at[i] > 0 and min_future < depth_at[i]:
            in_brace[i] = 1
        if tag_at[i] and tag_close_later:
            in_tag[i] = 1
        if closes_tag[i]:
            tag_close_later = True
        if depth_at[i] < min_future:
            min_future = depth_at[i]
    return in_brace, in_tag, kind_at


def _outcome_next_flow_field(ln: str, i: int, kind: str = "") -> bool:
    """True when position ``i`` begins a recognisable flow member: a quoted or bare
    key, a separator, and a scalar value that ends at a member separator, the
    closing delimiter or the end of the line. Prose continuations fail because
    their words run past the first scalar token."""
    n = len(ln)
    while i < n and ln[i] in " \t":
        i += 1
    quoted_key = False
    if i < n and ln[i] in "\"'":
        quoted_key = True
        q = ln[i]
        i += 1
        while i < n:
            if ln[i] == q:
                if q == "'" and i + 1 < n and ln[i + 1] == "'":
                    i += 2
                    continue
                break
            if ln[i] == "\\" and i + 1 < n and (
                q == '"'
                or (ln[i + 1] == "'" and i + 2 < n and (ln[i + 2].isalnum() or ln[i + 2] == "_"))
            ):
                i += 1
            i += 1
        if i >= n:
            return False
        i += 1
    else:
        start = i
        while i < n and (ln[i].isalnum() or ln[i] in "@$+.-_"):
            i += 1
        if i == start:
            return False
        if kind == "{":
            while True:
                j = i
                while j < n and ln[j] in " \t":
                    j += 1
                if j == i or j >= n or not (ln[j].isalnum() or ln[j] in "@$+.-_"):
                    break
                i = j
                while i < n and (ln[i].isalnum() or ln[i] in "@$+.-_"):
                    i += 1
    while i < n and ln[i] in " \t":
        i += 1
    if i >= n or ln[i] not in ":=":
        return False
    if ln[i] == ":" and i + 1 < n and ln[i + 1] not in " \t,}][{" and not quoted_key:
        return False
    i += 1
    while i < n and ln[i] in " \t":
        i += 1
    if kind == "{" and i < n and ln[i] in ",}]":
        while i < n and ln[i] in " \t":
            i += 1
        if i >= n or ln[i] == ",":
            return True
        if ln[i] in "}]":
            want = "}" if kind == "{" else "]"
            return ln[i] == want if kind else True
        return False
    if i < n and ln[i] in "\"'":
        q = ln[i]
        i += 1
        while i < n:
            if ln[i] == q:
                if q == "'" and i + 1 < n and ln[i + 1] == "'":
                    i += 2
                    continue
                break
            if ln[i] == "\\" and i + 1 < n and (
                q == '"'
                or (ln[i + 1] == "'" and i + 2 < n and (ln[i + 2].isalnum() or ln[i + 2] == "_"))
            ):
                i += 1
            i += 1
        if i >= n:
            return False
        i += 1
    elif i < n and ln[i] in "{[":
        stack2 = [ln[i]]
        i += 1
        q = ""
        while i < n and stack2:
            c2 = ln[i]
            if q:
                if c2 == "\\" and q == '"':
                    i += 1
                elif c2 == q:
                    q = ""
            elif c2 in "\"'":
                q = c2
            elif c2 in "{[":
                stack2.append(c2)
            elif c2 in "}]":
                if stack2[-1] != ("{" if c2 == "}" else "["):
                    return False
                stack2.pop()
            i += 1
        if stack2:
            return False
    else:
        start = i
        while i < n and ln[i] not in " \t,}]":
            i += 1
        if i == start:
            return False
        if kind == "{":
            while True:
                j = i
                while j < n and ln[j] in " \t":
                    j += 1
                if j == i or j >= n or ln[j] in ",}]#":
                    break
                i = j
                while i < n and ln[i] not in " \t,}]":
                    i += 1
            if any(ln[k] == ":" and k + 1 < i and ln[k + 1] in " \t" for k in range(start, i)):
                return False
    while i < n and ln[i] in " \t":
        i += 1
    if i >= n or ln[i] == ",":
        return True
    if ln[i] in "}]":
        want = "}" if kind == "{" else "]"
        return ln[i] == want if kind else True
    return False


def _outcome_field_in_structure(ln: str, pos: int, end: int, in_brace: "bytearray", in_tag: "bytearray", kind_at: "bytearray") -> bool:
    """True when the field at ``pos`` belongs to a recognisable JSON object, YAML
    flow mapping or XML tag, and its value is complete: in flow structure the value
    ends at a member separator or the closing delimiter, and in a tag it ends at
    whitespace or the tag end. Bracketed prose with a continuing message fails the
    completeness test even when the brackets themselves match."""
    vend = end
    while vend > pos and ln[vend - 1] in " \t,":
        vend -= 1
    nxt = vend
    while nxt < len(ln) and ln[nxt] in " \t":
        nxt += 1
    if in_tag[pos]:
        return vend >= len(ln) or ln[vend] in " \t/>"
    if in_brace[pos]:
        if not (nxt >= len(ln) or ln[nxt] in ",}]"):
            return False
        if nxt < len(ln) and ln[nxt] == ",":
            after = nxt + 1
            while after < len(ln) and ln[after] in " \t":
                after += 1
            trailing = after < len(ln) and ln[after] in "}]"
            if not trailing and not _outcome_next_flow_field(ln, nxt + 1, chr(kind_at[pos]) if kind_at[pos] else ""):
                return False
        if nxt < len(ln) and ln[nxt] in "}]":
            want = "}" if kind_at[pos] == ord("{") else "]"
            if ln[nxt] != want:
                return False
        j = pos - 1
        while j >= 0 and ln[j] in " \t\"\'":
            j -= 1
        return j >= 0 and ln[j] in "{[,"
    return False


def _outcome_strip_inert_counts(ln: str, *, literal_commas: bool = False) -> str:
    structure: "list[tuple[bytearray, bytearray] | None]" = [None]
    quote_scan = [0, 0]

    def comma_outside_quotes(end: int) -> bool:
        # CSV doubles quotes inside a cell, so raw `"` parity tracks cell
        # boundaries; a comma inside quotes is literal text, not a delimiter.
        pos, parity = quote_scan
        while pos < end:
            if ln[pos] == '"':
                parity ^= 1
            pos += 1
        quote_scan[0], quote_scan[1] = pos, parity
        return parity == 0

    def repl(m: "re.Match[str]") -> str:
        if _OUTCOME_INERT_ERROR_COUNT_PLAIN_RE.match(ln, m.start()):
            return ""
        # A comma the match consumed can be a delimited-field boundary: the
        # inert value is complete when what follows is a single simple field
        # that ends at the next delimiter or end of line (``beta,failures=false,200``).
        # Prose continuations (``failures=false,retrying …`` or ``, retrying``)
        # run into whitespace — or start with it — and never qualify. Inside a
        # quoted CSV cell or a parsed field the comma is literal text, so it
        # is never a boundary.
        if m.group(0).rstrip().endswith(",") and not literal_commas and comma_outside_quotes(m.end()):
            tail = ln[m.end():]
            if tail and tail[0] not in " \t":
                f = 0
                while f < len(tail) and tail[f] not in " \t,":
                    f += 1
                if f and (f >= len(tail) or tail[f] == ","):
                    return ""
        if structure[0] is None:
            structure[0] = _outcome_structure_map(ln)
        in_brace, in_tag, kind_at = structure[0]
        if _outcome_field_in_structure(ln, m.start(), m.end(), in_brace, in_tag, kind_at):
            return ""
        return m.group(0)

    return _OUTCOME_INERT_ERROR_COUNT_RE.sub(repl, ln)


def _outcome_is_error_line(ln: str, *, literal_commas: bool = False) -> bool:
    if _outcome_is_frame_line(ln) or _outcome_is_doc_link_line(ln):
        return False
    return _OUTCOME_ERR_ANY_RE.search(
        _outcome_strip_inert_counts(ln, literal_commas=literal_commas)
    ) is not None
