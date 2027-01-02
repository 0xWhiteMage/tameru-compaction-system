"""JSON/NDJSON summarization machinery — strangler S4 relocation from compress_context.

Byte-identical move: line/record detection, query needle extraction, array
summarization and the crush path. Cross-scope helpers that still live in the
monolith are imported lazily inside the functions that use them.
"""
from __future__ import annotations

import json
import re
import unicodedata
from typing import Any

from ...analysis.terms import _extract_entities, distinctive_query_terms, query_has_distinctive_selectors
from ...formats.families_system import _env_is_sensitive, _env_match
from ...formats.structured_reports import loads_for_rewrite
from ...trust.secrets import _secret_scan
from ...trust.trust_lines import _is_trust_risk_line

def _json_lines_parse(lines: list[str]) -> bool:
    """True when the text is JSON: the whole text parses, or at least half of the first 50 non-blank lines
    parse on their own as JSON objects/arrays (NDJSON)."""
    text = "\n".join(lines).strip()
    if not text or text[:1] not in "{[":
        sample = [ln.strip() for ln in lines if ln.strip()][:50]
    else:
        try:
            json.loads(text)
            return True
        except (ValueError, RecursionError):
            sample = [ln.strip() for ln in lines if ln.strip()][:50]
    ok = 0
    for ln in sample:
        if ln[:1] in "{[":
            try:
                json.loads(ln)
                ok += 1
            except (ValueError, RecursionError):
                pass
    return bool(sample) and ok * 2 >= len(sample)

def _unsafe_restored_line(ln: str) -> bool:
    """The line-level safety screens a verbatim restore must honour: the
    credential scan, the env-dump reducer's sensitive key/value test, and
    the trust-risk (injection-shaped) check — the same predicates the
    fact/error protection rules apply."""
    probe = ln if ln.isascii() else unicodedata.normalize("NFKC", ln)
    if _secret_scan(probe) or _is_trust_risk_line(probe):
        return True
    em = _env_match(probe)
    return em is not None and _env_is_sensitive(em.group(1), em.group(2))

class _JsonEvidence:
    """The call's protected error and outcome lines, read as JSON members and values.

    A line spliced into rewritten JSON lands in whichever object is there, so protected
    evidence is kept as the whole array item that carries it."""

    def __init__(self) -> None:
        self.members: list[tuple[str, Any]] = []
        self.values: list[Any] = []
        from ..restoration import _ERR_PROTECTED, _OUTCOME_PROTECTED

        for line in sorted({*_ERR_PROTECTED.get(), *_OUTCOME_PROTECTED.get()}):
            source = line.strip().rstrip(",")
            try:
                self.members.extend(loads_for_rewrite("{" + source + "}").items())
                continue
            except (ValueError, RecursionError):
                pass
            try:
                self.values.append(loads_for_rewrite(source))
            except (ValueError, RecursionError):
                continue

    def has_member(self, key: str, value: Any) -> bool:
        return (key, value) in self.members

    def in_item(self, item: Any) -> bool:
        if not self.members and not self.values:
            return False
        pending = [item]
        while pending:
            node = pending.pop()
            if node in self.values:
                break
            if isinstance(node, dict):
                if any(self.has_member(key, value) for key, value in node.items()):
                    break
                pending.extend(node.values())
            elif isinstance(node, list):
                pending.extend(node)
        else:
            return False
        rendered = json.dumps(item, ensure_ascii=False, indent=2)
        return not any(_is_trust_risk_line(line) for line in rendered.split("\n"))


def _crush_value(
    val: Any,
    depth: int,
    query_needles: list[str],
    query_selectors: list[re.Pattern[str]] | None = None,
    evidence: _JsonEvidence | None = None,
) -> Any:
    if query_selectors is None:
        from ..selection import _QUALIFIER_CUE_RE as _qcr
        from ..pipeline import _selector_patterns

        query_selectors = _selector_patterns(query_needles)
    if depth > 10:
        return val
    if val is None:
        return None
    if isinstance(val, list):
        if not val:
            return []
        matching = []
        query_matched = False
        for item in val:
            blob = json.dumps(item, ensure_ascii=False) if not isinstance(item, str) else item
            if query_selectors and any(selector.search(blob) for selector in query_selectors):
                query_matched = True
                matching.append(
                    _crush_value(item, depth + 1, query_needles, query_selectors, evidence)
                )
            elif evidence is not None and evidence.in_item(item):
                matching.append(item)
        # No Baseline RAG first-3 cliff: if nothing matches, keep the
        # whole array. Destructive crush only happens when needles hit.
        if query_matched:
            leftover = len(val) - len(matching)
            if leftover > 0:
                matching.append(f"... {leftover} more items")
            return matching
        return [
            _crush_value(x, depth + 1, query_needles, query_selectors, evidence)
            for x in val
        ]
    if isinstance(val, dict):
        out: dict[str, Any] = {}
        for k, v in val.items():
            if v is None:
                continue
            if isinstance(v, list) and not v:
                continue
            if isinstance(v, str) and not re.search(r"\s", v):
                # Opaque values are commonly hashes, tokens or identifiers;
                # shortening or dropping them destroys their exact meaning.
                out[k] = v
                continue
            if isinstance(v, str) and len(v) > 200:
                if evidence is not None and evidence.has_member(k, v):
                    out[k] = v
                    continue
                if query_selectors and any(
                    selector.search(v) for selector in query_selectors
                ):
                    out[k] = v
                    continue
                # lcc TRIM refusal: if the tail being cut carries a
                # qualifier/negation cue, truncation can invert the claim
                # ("granted to all staff" ← "…, except contractors").
                # A longer safe value beats a shorter misleading one.
                if _qcr.search(v, 100):
                    out[k] = v
                    continue
                out[k] = v[:100] + f"... [{len(v) - 100} more chars]"
                continue
            out[k] = _crush_value(v, depth + 1, query_needles, query_selectors, evidence)
        return out
    return val

def _json_query_needles(query: str) -> list[str]:
    terms = set(distinctive_query_terms(query))
    terms.update(_extract_entities(query))
    strong = {
        term
        for term in terms
        if any(ch.isdigit() for ch in term)
        or "-" in term
        or "_" in term
        or len(term) >= 8
    }
    return sorted(strong or terms)

_JSON_SUMMARY_STOP_WORDS = {
    "which", "what", "where", "when", "there", "their", "about", "with",
    "from", "that", "this", "have", "were", "been", "does", "didn", "why",
    "show", "list", "item", "items",
}

_JSON_SUMMARY_TRIGGERS = (
    "error", "fail", "exception", "denied", "invalid", "refund",
    "suspend", "timeout", "quota", "reject", "cancel",
)

def _summarize_json_arrays(
    value: Any, query: str, evidence: _JsonEvidence | None = None
) -> tuple[Any, bool]:
    changed = False
    query_words = set()
    for word in re.findall(r"[a-z]+", query.lower()):
        if len(word) < 4 or word in _JSON_SUMMARY_STOP_WORDS:
            continue
        query_words.add(word)
        for suffix in ("s", "ed", "ing"):
            if word.endswith(suffix) and len(word) - len(suffix) >= 4:
                query_words.add(word[:-len(suffix)])

    def process(node: Any, depth: int) -> Any:
        nonlocal changed
        if depth > 10:
            return node
        if isinstance(node, dict):
            return {key: process(val, depth + 1) for key, val in node.items()}
        if isinstance(node, list):
            items = [process(item, depth + 1) for item in node]
            if len(items) >= 20 and all(isinstance(item, dict) for item in items):
                key_counts: dict[str, int] = {}
                for item in items:
                    for key in item:
                        key_counts[key] = key_counts.get(key, 0) + 1
                common = {key for key, count in key_counts.items() if count >= len(items) * 0.9}
                dominant = {}
                dominant_counts = {}
                for key in common:
                    values = [item.get(key) for item in items]
                    if all(isinstance(val, (str, bool)) or val is None for val in values):
                        value_counts: dict[object, int] = {}
                        for val in values:
                            value_counts[val] = value_counts.get(val, 0) + 1
                        best, best_count = max(value_counts.items(), key=lambda kv: kv[1])
                        if best_count >= len(items) * 0.8:
                            dominant[key] = best
                            dominant_counts[key] = best_count
                keep = []
                item_texts = [json.dumps(item, ensure_ascii=False).lower() for item in items]
                distinctive_query_words = {
                    word
                    for word in query_words
                    if sum(word in item_text for item_text in item_texts) <= len(items) * 0.2
                }
                for item, item_text in zip(items, item_texts):
                    unusual = any(key not in common for key in item)
                    if not unusual:
                        unusual = any(item.get(key) != val for key, val in dominant.items())
                    if not unusual:
                        unusual = any(trigger in item_text for trigger in _JSON_SUMMARY_TRIGGERS)
                    if not unusual and distinctive_query_words:
                        unusual = any(word in item_text for word in distinctive_query_words)
                    if not unusual and evidence is not None:
                        unusual = evidence.in_item(item)
                    if unusual:
                        keep.append(item)
                if keep and len(keep) <= len(items) * 0.2:
                    changed = True
                    first = items[0]
                    new_items = []
                    if not any(first is item for item in keep):
                        new_items.append(first)
                    new_items.extend(keep)
                    omitted = len(items) - len(new_items)
                    common_ordered = [key for key in first if key in common]
                    if dominant:
                        summary = "; ".join(
                            f"{key}={json.dumps(dominant[key], ensure_ascii=False)} x{dominant_counts[key]}"
                            for key in common_ordered
                            if key in dominant
                        ) or "no dominant values"
                    else:
                        summary = "no dominant values"
                    new_items.append(
                        f"... {omitted} similar items omitted (keys: {', '.join(common_ordered)}; "
                        f"original array: {summary})"
                    )
                    return new_items
            return items
        return node

    return process(value, 0), changed

def _summarize_ndjson(stripped: str, query: str) -> str | None:
    lines = [line for line in stripped.splitlines() if line.strip()]
    if len(lines) < 20:
        return None

    parsed = []
    for line in lines:
        try:
            obj = loads_for_rewrite(line)
        except (ValueError, RecursionError):
            return None
        if not isinstance(obj, dict):
            return None
        parsed.append(obj)

    try:
        result, changed = _summarize_json_arrays(parsed, query)
    except RecursionError:
        return None

    if not changed or not isinstance(result, list):
        return None

    used = set()
    rendered = []
    for item in result:
        if isinstance(item, str):
            rendered.append(item)
        else:
            for j, candidate in enumerate(parsed):
                if j in used:
                    continue
                if candidate == item:
                    used.add(j)
                    rendered.append(lines[j])
                    break
            else:
                return None

    rendered_text = "\n".join(rendered)
    if len(rendered_text) < len(stripped) * 0.92:
        return rendered_text
    return None

def preprocess_json(text: str, query: str) -> str:
    """Crush whole-document JSON. A rewritten document is returned as it was serialized: lines
    restored into it would join the wrong object. Protected error and outcome evidence survives as
    whole array items instead. Line-oriented (NDJSON) output still gets its lost lines back."""
    if not isinstance(text, str):
        raise TypeError(f"text must be str, got {type(text).__name__}")
    if not isinstance(query, str):
        raise TypeError(f"query must be str, got {type(query).__name__}")
    from ..restoration import _restore_fact_lines

    crushed = _crush_json_text(text, query)
    if crushed == text or _is_json_document(crushed):
        return crushed
    return _restore_fact_lines(text, crushed)


def _is_json_document(text: str) -> bool:
    try:
        loads_for_rewrite(text)
    except (ValueError, RecursionError):
        return False
    return True

def _crush_json_text(text: str, query: str) -> str:
    stripped = text.strip()
    if not query_has_distinctive_selectors(query):
        try:
            parsed = loads_for_rewrite(stripped)
        except (ValueError, RecursionError):
            ndjson = _summarize_ndjson(stripped, query)
            if ndjson is not None:
                return ndjson
            return text
        try:
            result, changed = _summarize_json_arrays(parsed, query, _JsonEvidence())
        except RecursionError:
            return text
        if changed:
            try:
                dumped = json.dumps(result, ensure_ascii=False, indent=2)
            except (TypeError, ValueError, RecursionError):
                return text
            if len(dumped) < len(stripped) * 0.92:
                return dumped
        return text
    needles = _json_query_needles(query)
    try:
        parsed = loads_for_rewrite(stripped)
    except (ValueError, RecursionError):  # JSONDecodeError + the 4300-digit int limit
        return text
    try:
        crushed = _crush_value(parsed, 0, needles, evidence=_JsonEvidence())
    except RecursionError:
        return text
    try:
        dumped = json.dumps(crushed, ensure_ascii=False, indent=2)
    except (TypeError, ValueError, RecursionError):
        return text
    if len(dumped) < len(stripped) * 0.92:
        return dumped
    return text

def _compact_json(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


_JSON_OPENER_RE = re.compile(r"[{\[]")

_JSON_SCAN_RE = re.compile(r'[\\"{}\[\]]')

def _detect_json_payloads(text: str) -> list[tuple[int, int, str]]:
    """Find JSON object/array spans in the text.

    Returns a list of (start, end, json_string) tuples where start/end are
    character offsets into the original text.

    Perf (v1.5.0): the scanners jump between the characters that can change
    their state (openers; quotes, backslashes and brackets) instead of
    stepping through every character; the spans are unchanged.
    """
    payloads = []
    i = 0
    n = len(text)
    find_opener = _JSON_OPENER_RE.search
    find_special = _JSON_SCAN_RE.search
    while i < n:
        opener = find_opener(text, i)
        if opener is None:
            break
        i = opener.start()
        # Try to find the matching close
        depth = 0
        in_string = False
        j = i
        while True:
            hit = find_special(text, j)
            if hit is None:
                j = n
                break
            j = hit.start()
            c = text[j]
            if c == "\\":
                if in_string:
                    j += 2  # the escaped character is skipped, whatever it is
                    continue
            elif c == '"':
                in_string = not in_string
            elif not in_string:
                if c in "{[":
                    depth += 1
                else:
                    depth -= 1
                    if depth == 0:
                        break
            j += 1
        if j < n and depth == 0:
            candidate = text[i:j + 1]
            # Only count if it's a reasonable JSON payload (> 200 chars)
            if len(candidate) > 200:
                payloads.append((i, j + 1, candidate))
            i = j + 1
        else:
            # The first unmatched opener already scanned the remaining
            # suffix. Restarting at every later opener makes malformed
            # input quadratic. Stop and preserve the original text; the
            # caller's fail-open path is safer than speculative recovery.
            break
    return payloads

def _crush_json_items(payload: str, query: str, max_keep: int = 50) -> str | None:
    """Crush redundant array items in a JSON payload.

    Only arrays longer than max_keep and consisting entirely of objects
    are eligible. An eligible array is reduced to its query matches only
    if at least one item matches. Return None if rewriting does not help.
    """
    try:
        data = loads_for_rewrite(payload)
    except (ValueError, RecursionError):  # JSONDecodeError + the 4300-digit int limit
        return None

    # Find arrays to crush: top-level list, or dicts with list values
    # whose items are dicts (the "catalog" pattern).
    arrays_to_crush: list[list[Any]] = []
    pending = [data]
    while pending:
        obj = pending.pop()
        if isinstance(obj, list) and len(obj) > max_keep:
            if all(isinstance(item, dict) for item in obj):
                arrays_to_crush.append(obj)
        elif isinstance(obj, dict):
            pending.extend(reversed(obj.values()))

    if not arrays_to_crush:
        return None

    if not query_has_distinctive_selectors(query):
        return None
    query_terms = set(_json_query_needles(query))
    if not query_terms:
        return None
    from ..pipeline import _selector_patterns

    query_selectors = _selector_patterns(query_terms)

    total_crushed = 0
    for arr in arrays_to_crush:
        kept_items = []
        for item in arr:
            try:
                item_str = json.dumps(item, ensure_ascii=False)
            except RecursionError:
                return None
            if any(selector.search(item_str) for selector in query_selectors):
                kept_items.append(item)
        if not kept_items or len(kept_items) == len(arr):
            continue

        total_crushed += len(arr) - len(kept_items)

        arr[:] = kept_items

    if total_crushed == 0:
        return None

    try:
        result = json.dumps(data, indent=2, ensure_ascii=False)
    except RecursionError:
        return None
    # Only use the crushed version if it's actually shorter
    if len(result) < len(payload):
        return result
    return None

def _preprocess_json(text: str, query: str) -> str:
    """Detect and crush JSON payloads in the text. 1.10.0 (S5): protected fact lines are restored
    verbatim — the crush may shorten them but may not delete them."""
    from ..restoration import _restore_fact_lines

    return _restore_fact_lines(text, _crush_embedded_json(text, query))

def _crush_embedded_json(text: str, query: str) -> str:
    """Find JSON spans, crush redundant array items, and splice the crushed versions back into the
    text. Falls back to the original text if no JSON is found or crushing doesn't help."""
    payloads = _detect_json_payloads(text)
    if not payloads:
        return text

    parts: list[str] = []
    cursor = 0
    for start, end, payload in payloads:
        crushed = _crush_json_items(payload, query)
        if crushed is not None:
            parts.extend((text[cursor:start], crushed))
            cursor = end

    if not parts:
        return text
    parts.append(text[cursor:])
    return "".join(parts)
