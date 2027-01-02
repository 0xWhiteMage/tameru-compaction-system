"""Transcript-level extractive prune — harness-agnostic, no host imports.

Strangler S10a relocation: byte-identical move of the flat transcript.py
into the transcript/ package (C05). Canonical-owner rewiring: contract_gates
shim -> core.gates, compress_context facade -> core.pipeline.

Operates on OpenAI-style message lists (``[{"role": ..., "content": ...}]``),
the convention shared by Hermes, OpenCode, Codex, and most agent harnesses.
Turns bulky old tool-result payloads into extractive keep/drop using the
same compress_context contract. Safe to unit-test standalone.
"""
from __future__ import annotations

import json
import re
from collections.abc import Callable
from typing import Any

from ..core.gates import GENERIC_WORDS as GENERIC_WORDS
from ..foundation.text import _nfkc as _nfkc, _split_cjk_edges as _split_cjk_edges
from ..analysis.terms import _extract_entities as _extract_entities, _extract_terms as _extract_terms
from ..core.pipeline import (
    _SUMMARY_STRUCTURED_TOKEN_RE as _SUMMARY_STRUCTURED_TOKEN_RE,
    _selector_patterns as _selector_patterns,
    _summary_preserves_required_facts as _summary_preserves_required_facts,
    compress_context as compress_context,
)
from ..core.preprocess.json import (
    _detect_json_payloads as _detect_json_payloads,
    _json_query_needles as _json_query_needles,
    preprocess_json as preprocess_json,
)
from ..core.render import _FLAGGED_BLOCK_WITHHELD as _FLAGGED_BLOCK_WITHHELD

MIN_TOOL_CHARS = 800
PROTECT_LAST_TOOL = 2

_ASCII_WORD_RE = re.compile(r"[a-z0-9]+")

_PRESERVATION_VERBS = {"carry", "keep", "preserve", "remember", "retain"}
_PRESERVATION_QUANTIFIERS = {"all", "entire", "every", "everything", "full"}
_PRESERVATION_OBJECTS = {
    "content",
    "context",
    "detail",
    "details",
    "fact",
    "facts",
    "history",
    "info",
    "information",
}


_TEXT_PART_TYPES = frozenset({"text", "input_text", "output_text"})

# task_query limits. Tool-call argument leaves are usually paths, commands or
# patterns, so they get a tighter per-part cap than free text; that keeps one
# huge ``old_string``/``content`` argument from using up the whole budget.
_QUERY_PART_CHARS = 600
_QUERY_ARG_CHARS = 240
_QUERY_MAX_DEPTH = 8
_QUERY_MAX_NODES = 4096
_QUERY_ARG_JSON_CHARS = 65536

# ``data:<mime>[;param]*,<payload>`` -- the payload charset is base64 plus
# percent-encoding, so text that follows the URI is not swallowed. Every part is
# printable ASCII and length-bounded: unbounded, one ``data:a/b;`` with no comma
# scans to the end of a whitespace-free run and a text with many of them costs
# O(n^2); and ``_clean_query_text`` relies on a URI being a single run of
# printable ASCII.
_DATA_URI_RE = re.compile(
    r"(?<![\w])data:[A-Za-z0-9_.+-]{1,127}/[A-Za-z0-9_.+-]{1,127}"
    r"(?:;[\x21-\x2b\x2d-\x3a\x3c-\x7e]{0,255}){0,16},"
    r"[A-Za-z0-9+/=%_.~-]*"
)
# A run of >=200 printable ASCII chars without whitespace is a blob (base64,
# hex, minified data), never a task description. ASCII-only on purpose:
# CJK prose has no spaces, so a long Japanese paragraph must survive.
_LONG_TOKEN_RE = re.compile(r"[\x21-\x7e]{200,}")


def text_of(content: Any) -> str:
    """Plain text of a message ``content`` field, whatever its shape.

    - ``str`` -> returned as is.
    - ``list`` (multimodal parts) -> the text of parts whose ``type`` is
      ``text``/``input_text``/``output_text``, plus bare ``str`` parts, joined
      with ``"\\n"``. Image, base64 and every other part type is skipped.
    - ``dict`` with a ``str`` ``"text"`` -> that text.
    - anything else (``None``, numbers, ...) -> ``""``.
    """
    if isinstance(content, str):
        return content
    if isinstance(content, dict):
        text = content.get("text")
        return text if isinstance(text, str) else ""
    if isinstance(content, list):
        parts: list[str] = []
        for part in content:
            if isinstance(part, str):
                parts.append(part)
            elif (
                isinstance(part, dict)
                and isinstance(part.get("type"), str)
                and part["type"] in _TEXT_PART_TYPES
            ):
                text = part.get("text")
                if isinstance(text, str):
                    parts.append(text)
        return "\n".join(parts)
    return ""


def last_user_text(messages: list[dict[str, Any]]) -> str:
    for msg in reversed(messages or []):
        if isinstance(msg, dict) and msg.get("role") == "user":
            return text_of(msg.get("content"))
    return ""


# Smallest prefix ``_clean_query_text`` looks at when it is given a ``limit``.
_CLEAN_WINDOW_MIN = 4096


def _clean_query_text(text: str, limit: int | None = None) -> str:
    """Drop ``data:`` URIs and base64-like blobs (>=200 printable non-space chars).

    ``limit`` says how many leading characters of the result the caller will
    use. ``task_query`` runs once per tool result against the same (possibly
    huge) user messages, so cleaning them in full each time would cost O(size)
    per call. With a ``limit`` only a prefix is cleaned, and it grows (x4) until
    it yields ``limit`` characters or covers the whole text. The cut can split a
    blob or a word, so the trailing run of printable characters is dropped from
    a truncated result; what is returned is always a prefix of the full clean.
    """
    window = len(text) if limit is None else max(4 * limit, _CLEAN_WINDOW_MIN)
    while True:
        cleaned = _LONG_TOKEN_RE.sub(" ", _DATA_URI_RE.sub(" ", text[:window]))
        if window >= len(text):
            return cleaned.strip()
        end = len(cleaned)
        while end and "!" <= cleaned[end - 1] <= "~":
            end -= 1
        cleaned = cleaned[:end].strip()
        if len(cleaned) >= (limit or 0):
            return cleaned
        window *= 4


def _string_leaves(value: Any, depth: int = 0) -> list[str]:
    """Bounded prefix of string leaves of a JSON-like structure, in document order."""
    out: list[str] = []
    stack = [(iter((value,)), depth)]
    visited = 0
    while stack and visited < _QUERY_MAX_NODES:
        children, level = stack[-1]
        try:
            child = next(children)
        except StopIteration:
            stack.pop()
            continue
        visited += 1
        if isinstance(child, str):
            out.append(child)
        elif level < _QUERY_MAX_DEPTH:
            if isinstance(child, dict):
                stack.append((iter(child.values()), level + 1))
            elif isinstance(child, (list, tuple)):
                stack.append((iter(child), level + 1))
    return out


def _call_name_and_args(call: Any) -> tuple[str, Any]:
    """(function name, arguments) of an OpenAI-style or flat tool call."""
    if not isinstance(call, dict):
        return "", None
    fn = call.get("function")
    if not isinstance(fn, dict):
        fn = {}
    name = fn.get("name") or call.get("name") or ""
    args = fn.get("arguments", call.get("arguments"))
    return (name if isinstance(name, str) else ""), args


def _tool_calls(message: dict[str, Any]) -> list[Any] | tuple[Any, ...]:
    calls = message.get("tool_calls")
    return calls if isinstance(calls, (list, tuple)) else ()


def _arg_leaves(args: Any) -> list[str]:
    """String leaves of tool-call arguments given as a JSON string or a dict."""
    if isinstance(args, str):
        if len(args) > _QUERY_ARG_JSON_CHARS:
            return []
        try:
            parsed = json.loads(args)
        except (ValueError, RecursionError):
            return [args]
        return _string_leaves(parsed)
    return _string_leaves(args)


def _id_variants(*values: Any) -> frozenset[str]:
    """Every spelling of one tool-call id.

    Responses-style transports (Hermes' Codex path) give a call an ``id``, a
    ``call_id`` and a ``response_item_id`` that differ, and the ``role: tool``
    message answers with ``call_id`` or a composite ``call_id|response_item_id``.
    All of those name ONE call, so ids are compared as sets of variants.
    """
    variants: set[str] = set()
    for raw in values:
        if raw is None or isinstance(raw, (dict, list, bool)):
            continue
        text = str(raw).strip()
        if text:
            variants.add(text)
            variants.update(part for part in (p.strip() for p in text.split("|")) if part)
    return frozenset(variants)


def _call_id_variants(call: Any) -> frozenset[str]:
    if not isinstance(call, dict):
        return frozenset()
    return _id_variants(call.get("id"), call.get("call_id"), call.get("response_item_id"))


def _find_tool_call(
    messages: list[dict[str, Any]], idx: int, call_id: str,
    *, is_scaffold: Callable[[dict[str, Any]], bool] | None = None,
) -> Any:
    """The assistant tool_call that ``call_id`` answers, nearest before ``idx`` first."""
    wanted = _id_variants(call_id)
    for i in range(min(idx, len(messages)) - 1, -1, -1):
        msg = messages[i]
        if not isinstance(msg, dict) or msg.get("role") != "assistant":
            continue
        if is_scaffold is not None and is_scaffold(msg):
            continue
        for call in _tool_calls(msg):
            if wanted & _call_id_variants(call):
                return call
    return None


def task_query(
    messages: list[dict[str, Any]],
    idx: int,
    *,
    focus: str | None = None,
    max_chars: int = 2000,
    skip_user: Callable[[dict[str, Any]], bool] | None = None,
    is_scaffold: Callable[[dict[str, Any]], bool] | None = None,
    normalise: bool = False,
    include_call: bool = True,
) -> list[str]:
    """Query parts describing what the agent is doing around ``messages[idx]``.

    ``messages[idx]`` is normally a tool result about to be compressed. A last
    user message such as "continue" says nothing about it, so the query is built
    from the surrounding task. Parts, in priority order:

    1. ``focus`` (an explicit topic, e.g. a ``/compress <topic>`` argument);
    2. the function name and string argument values of the assistant tool call
       that produced this result (``messages[idx]["tool_call_id"]``, matched
       against the call's ``id``/``call_id``/``response_item_id`` and either half
       of a ``call_id|response_item_id`` composite);
    3. the first assistant message after ``idx``: its text and the string
       arguments of its tool calls (what the agent did with the result);
    4. the last user message with non-empty text, scanning backwards
       (``skip_user(msg)`` true skips a message, e.g. synthetic injections);
    5. the first such user message (the original task).

    ``is_scaffold(msg)`` true drops ANY message (host scaffolding, compaction hand-off rows) from the query;
    ``normalise=True`` reads every part as NFKC (full-width punctuation becomes ASCII) and puts a space between an
    ASCII identifier and the CJK text glued to it (``test_auth.py为什么``). See :func:`build_query`.

    Returns an ordered list: parts are de-duplicated, empty ones dropped, each
    capped, and ``data:`` URIs and base64-like tokens (runs of >=200 printable
    ASCII characters without whitespace; CJK prose is kept) removed. The list never exceeds ``max_chars`` characters in
    total (counting one ``"\\n"`` between parts); when the budget runs out,
    lower-priority parts are cut or dropped first. Join with ``"\\n"`` or
    ``" "`` to get a query string.
    """
    if max_chars <= 0 or not messages:
        return []

    parts: list[str] = []
    seen: set[str] = set()
    used = 0
    full = False

    def add(raw: Any, cap: int = _QUERY_PART_CHARS) -> None:
        nonlocal used, full
        if full or not isinstance(raw, str):
            return
        text = _clean_query_text(raw, cap)[:cap]
        if normalise and text:
            text = _split_cjk_edges(_nfkc(text))[:cap]
        if not text:
            return
        room = max_chars - used - (1 if parts else 0)
        if room <= 0:
            full = True
            return
        if len(text) > room:
            text = text[:room]
            full = True
        text = text.rstrip()
        # De-duplicate what is actually emitted (after the cap and the budget
        # cut), so two long parts that differ only past the cap are not both kept.
        key = " ".join(text.split())
        if not key or key in seen:
            return
        seen.add(key)
        parts.append(text)
        used += len(text) + (1 if len(parts) > 1 else 0)
        full = full or used >= max_chars

    if isinstance(focus, str):
        add(focus)
    elif focus:
        add(text_of(focus))

    if full:
        return parts
    msg = messages[idx] if isinstance(idx, int) and 0 <= idx < len(messages) else None
    call_id = str((msg or {}).get("tool_call_id") or "") if isinstance(msg, dict) else ""
    if include_call and call_id:
        name, args = _call_name_and_args(
            _find_tool_call(messages, idx, call_id, is_scaffold=is_scaffold)
        )
        add(name, _QUERY_ARG_CHARS)
        for leaf in (() if full else _arg_leaves(args)):
            add(leaf, _QUERY_ARG_CHARS)
            if full:
                break

    if full:
        return parts
    if isinstance(idx, int):
        for i in range(max(idx + 1, 0), len(messages)):
            follow = messages[i]
            if isinstance(follow, dict) and follow.get("role") == "assistant" and not (
                is_scaffold is not None and is_scaffold(follow)
            ):
                add(text_of(follow.get("content")))
                for call in _tool_calls(follow):
                    if full:
                        break
                    for leaf in _arg_leaves(_call_name_and_args(call)[1]):
                        add(leaf, _QUERY_ARG_CHARS)
                        if full:
                            break
                break

    if full:
        return parts

    def real_user_text(m: Any) -> str:
        """Text of a user message that counts (non-blank, not skipped), else ``""``."""
        if not isinstance(m, dict) or m.get("role") != "user":
            return ""
        text = text_of(m.get("content"))
        if not text or text.isspace() or (skip_user is not None and skip_user(m)):
            return ""
        if is_scaffold is not None and is_scaffold(m):
            return ""
        return text

    # Scan lazily from each end: ``skip_user`` runs only until a message is
    # accepted, not once per user message on every call.
    last_user = next((t for t in map(real_user_text, reversed(messages)) if t), "")
    add(last_user)
    if full:
        return parts
    add(next((t for t in map(real_user_text, messages) if t), ""))
    return parts


def build_query(
    messages: list[dict[str, Any]],
    idx: int,
    *,
    focus: str | None = None,
    max_chars: int = 2000,
    skip_user: Callable[[dict[str, Any]], bool] | None = None,
    is_scaffold: Callable[[dict[str, Any]], bool] | None = None,
) -> str:
    """The one query a host passes to ``compress_context`` for ``messages[idx]`` (1.10.0, deterministic).

    Order: ``focus``, the tool name and its arguments, the assistant turn after the call, the LAST real user message,
    the FIRST real user message. The tool call comes before any user text, so its identifiers survive the
    ``max_chars`` cut however long the user message is. ``is_scaffold(msg)`` excludes host scaffolding and
    compaction hand-off rows. Full-width punctuation is normalised and CJK text is split from an adjacent
    identifier. Same input, same string."""
    return chr(10).join(task_query(
        messages, idx, focus=focus, max_chars=max_chars, skip_user=skip_user, is_scaffold=is_scaffold,
        normalise=True,
    ))


def build_selector_query(
    messages: list[dict[str, Any]],
    idx: int,
    *,
    focus: str | None = None,
    max_chars: int = 2000,
    skip_user: Callable[[dict[str, Any]], bool] | None = None,
    is_scaffold: Callable[[dict[str, Any]], bool] | None = None,
) -> str:
    """``build_query`` without the producing call's name and arguments (1.10.0, deterministic).

    Passed as ``compress_context(..., selector_query=...)`` so the destructive selector pre-filters
    key on the user's question (and the follow-up), not on tokens that only occur in the tool call
    that produced this output — a ``host-07`` arg should not decide which CSV rows survive. Scoring,
    selection and confidence still see the full ``build_query`` string."""
    return chr(10).join(task_query(
        messages, idx, focus=focus, max_chars=max_chars, skip_user=skip_user, is_scaffold=is_scaffold,
        normalise=True, include_call=False,
    ))


def _requests_full_preservation(query: str) -> bool:
    words = set(_ASCII_WORD_RE.findall((query or "").casefold()))
    if not words.intersection(_PRESERVATION_VERBS):
        return False
    if "everything" in words:
        return True
    return bool(
        words.intersection(_PRESERVATION_QUANTIFIERS)
        and words.intersection(_PRESERVATION_OBJECTS)
    )


def _distinctive_evidence_tokens(text: str) -> set[str]:
    """Return exact anchors strong enough to prove bulky evidence survived."""
    candidates = (
        _SUMMARY_STRUCTURED_TOKEN_RE.findall(text)
        + _extract_entities(text)
        + _extract_terms(text)
    )
    anchors: set[str] = set()
    for candidate in candidates:
        token = str(candidate).strip().casefold()
        if not token or token in GENERIC_WORDS:
            continue
        if (
            len(token) >= 8
            or any(character.isdigit() for character in token)
            or any(separator in token for separator in "._:/-")
        ):
            anchors.add(token)
    return anchors


def _json_query_answer_requirements(
    content: str, query: str
) -> tuple[set[str], set[tuple[str, bool]]]:
    """Return text answers and typed boolean requirements from matching JSON."""
    parsed_values: list[Any] = []

    def parse_payload(payload: str) -> None:
        normalised = preprocess_json(payload, query)
        try:
            parsed_values.append(json.loads(normalised))
        except (ValueError, RecursionError):  # JSONDecodeError + the 4300-digit int limit
            return

    parse_payload(content)
    if not parsed_values:
        for _start, _end, payload in _detect_json_payloads(content):
            parse_payload(payload)
    if not parsed_values:
        return set(), set()

    needles = [needle.casefold() for needle in _json_query_needles(query)]
    selectors = _selector_patterns(needles)
    query_shadow = (query or "").casefold()
    query_words = set(_ASCII_WORD_RE.findall(query_shadow))

    answers: set[str] = set()
    booleans: set[tuple[str, bool]] = set()

    def visit(value: Any, depth: int = 0) -> None:
        if depth > 12:
            return
        if isinstance(value, dict):
            try:
                record = json.dumps(value, ensure_ascii=False).casefold()
            except (TypeError, ValueError, RecursionError):
                record = ""
            if selectors and any(selector.search(record) for selector in selectors):
                for key, scalar in value.items():
                    key_words = set(_ASCII_WORD_RE.findall(str(key).casefold()))
                    if not key_words.intersection(query_words):
                        continue
                    if isinstance(scalar, bool):
                        field = str(key).strip().casefold()
                        if field:
                            booleans.add((field, scalar))
                        continue
                    if not isinstance(scalar, (str, int, float)):
                        continue
                    answer = str(scalar).strip()
                    if answer and answer.casefold() not in query_shadow:
                        answers.add(answer)
            for child in value.values():
                visit(child, depth + 1)
        elif isinstance(value, list):
            for child in value:
                visit(child, depth + 1)

    for parsed in parsed_values:
        visit(parsed)
    return answers, booleans


def _json_query_answers(content: str, query: str) -> set[str]:
    """Return scalar values under queried keys in query-matching JSON records."""
    answers, booleans = _json_query_answer_requirements(content, query)
    return answers | {str(value).casefold() for _field, value in booleans}


def _boolean_requirement_satisfied(field: str, expected: bool, post: str) -> bool:
    """Recognise explicit and natural-language boolean answers for one field."""
    words = re.findall(r"[a-z0-9]+", field.casefold())
    if not words:
        return False
    field_pattern = r"[\s_-]+".join(re.escape(word) for word in words)
    field_ref = rf"(?<![a-z0-9_]){field_pattern}(?![a-z0-9_])"
    explicit = re.finditer(
        rf"{field_ref}[\"']?\s*(?:(?:is|equals?)\s+|[=:]\s*)?"
        r"(not\s+)?(true|yes|on|false|no|off)\b",
        post,
        re.IGNORECASE,
    )
    explicit_values: set[bool] = set()
    for match in explicit:
        value = match.group(2).casefold() in {"true", "yes", "on"}
        if match.group(1):
            value = not value
        explicit_values.add(value)
    if explicit_values:
        return explicit_values == {expected}

    negated = bool(
        re.search(
            rf"\b(?:is\s+)?(?:not|never)\s+(?:currently\s+)?{field_ref}",
            post,
            re.IGNORECASE,
        )
    )
    positive = bool(re.search(field_ref, post, re.IGNORECASE)) and not negated

    field_key = "_".join(words)
    if field_key == "enabled":
        not_disabled = bool(re.search(r"\bnot\s+disabled\b", post, re.IGNORECASE))
        disabled = bool(re.search(r"\bdisabled\b", post, re.IGNORECASE)) and not not_disabled
        positive = positive or not_disabled
        negated = negated or disabled
    elif field_key == "active":
        not_inactive = bool(re.search(r"\bnot\s+inactive\b", post, re.IGNORECASE))
        inactive = bool(re.search(r"\binactive\b", post, re.IGNORECASE)) and not not_inactive
        positive = positive or not_inactive
        negated = negated or inactive

    return positive if expected else negated


def _pending_tool_calls(messages: list[dict[str, Any]]) -> set[str]:
    """Tool-call ids of the trailing assistant turn that no tool message answers.

    Only the trailing turn counts: the LAST assistant message, if it carries
    ``tool_calls``, plus the ``tool`` messages after it. An orphan call earlier
    in the history (a result lost to a crash, an interrupted turn, a history
    rewrite) is not "in flight" once the agent has produced a later assistant
    message, so it must not block ``trajectory_gate`` for the rest of the
    session. A trailing assistant message without ``tool_calls`` leaves nothing
    pending.

    A call is answered when any spelling of its id (``id``, ``call_id``,
    ``response_item_id``, or either half of a ``call_id|response_item_id``
    composite) matches the ``tool_call_id`` of a later tool message. The
    returned set holds each pending call's ``id`` (``call_id`` when it has none).
    """
    last = -1
    for i in range(len(messages) - 1, -1, -1):
        if messages[i].get("role") == "assistant":
            last = i
            break
    if last < 0:
        return set()
    calls = [
        call
        for call in _tool_calls(messages[last])
        if _call_id_variants(call)
    ]
    if not calls:
        return set()
    answered: set[str] = set()
    for m in messages[last + 1 :]:
        if m.get("role") == "tool":
            answered |= _id_variants(m.get("tool_call_id"))
    return {
        str(call.get("id") or call.get("call_id") or call.get("response_item_id"))
        for call in calls
        if not _call_id_variants(call) & answered
    }


def _canonical_call_args(args: Any) -> str:
    """Canonical string representation of tool-call arguments."""
    if isinstance(args, str):
        if len(args) > _QUERY_ARG_JSON_CHARS:
            return str(args)
        try:
            parsed = json.loads(args)
            return json.dumps(parsed, sort_keys=True, ensure_ascii=False)
        except (TypeError, ValueError, RecursionError):
            return str(args)
    try:
        return json.dumps(args, sort_keys=True, ensure_ascii=False)
    except (TypeError, ValueError, RecursionError):
        return repr(args)


def _call_signature(msg: dict[str, Any]) -> list[tuple[str, str]]:
    """Deterministic (name, canonical-args) pairs for an assistant message."""
    sigs: list[tuple[str, str]] = []
    for call in _tool_calls(msg):
        if not isinstance(call, dict):
            continue
        name, args = _call_name_and_args(call)
        sigs.append((name, _canonical_call_args(args)))
    return sigs


def trajectory_gate(
    messages: list[dict[str, Any]], *, stuck_run: int = 3
) -> tuple[bool, str]:
    """SelfCompact-style timing rubric, deterministic version.

    Compaction is suppressed when:
    - ``pending-tool-calls``: the trailing assistant turn requested tools that
      have no result yet — the trajectory is mid-derivation and pruning could
      evict context the in-flight call needs (SelfCompact C1 closed-unit).
      Orphan calls earlier in the history do not count.
    - ``stuck-loop``: the last ``stuck_run`` assistant turns issued identical
      tool calls — the agent is looping; the correct move is to diagnose,
      not to erase evidence of the loop (SelfCompact N1 not-stuck).

    Returns ``(allowed, reason)``. The gate only ever suppresses — the
    fail-safe direction — so it is safe to leave enabled by default.
    """
    if type(stuck_run) is not int or stuck_run < 2:
        return False, "invalid-stuck-run"
    if not messages:
        return True, "ok"
    if any(
        not isinstance(m, dict)
        or (
            m.get("role") == "assistant"
            and m.get("tool_calls") is not None
            and not isinstance(m["tool_calls"], (list, tuple))
        )
        for m in messages
    ):
        return False, "malformed-transcript"
    trailing_assistant = next(
        (m for m in reversed(messages) if m.get("role") == "assistant"), None
    )
    if trailing_assistant and any(
        not _call_id_variants(call)
        for call in trailing_assistant.get("tool_calls") or []
    ):
        return False, "unidentifiable-tool-calls"
    if _pending_tool_calls(messages):
        return False, "pending-tool-calls"
    assistant = [m for m in messages if m.get("role") == "assistant"]
    if len(assistant) >= stuck_run:
        tail = assistant[-stuck_run:]
        sigs = [_call_signature(m) for m in tail]
        if all(s and s == sigs[0] for s in sigs):
            return False, "stuck-loop"
    return True, "ok"


def apply_extractive_tool_prune(
    messages: list[dict[str, Any]],
    query: str | None = None,
    *,
    min_chars: int = MIN_TOOL_CHARS,
    protect_last_tool: int = PROTECT_LAST_TOOL,
    timing_gate: bool = True,
) -> tuple[list[dict[str, Any]], int]:
    """Compress old bulky tool payloads. Returns (messages, n_changed).

    If nothing changes — or ``timing_gate`` suppresses the pass — returns
    the same list object.
    """
    if not messages:
        return messages, 0
    if (
        type(min_chars) is not int or min_chars < 0
        or type(protect_last_tool) is not int or protect_last_tool < 0
        or (query is not None and not isinstance(query, str))
        or any(not isinstance(m, dict) for m in messages)
    ):
        return messages, 0
    if timing_gate:
        allowed, _reason = trajectory_gate(messages)
        if not allowed:
            return messages, 0
    q = query if query is not None else last_user_text(messages)
    if _requests_full_preservation(q):
        return messages, 0
    tool_idxs = [i for i, m in enumerate(messages) if m.get("role") == "tool"]
    skip = set(tool_idxs[-protect_last_tool:]) if protect_last_tool else set()
    out: list[dict[str, Any]] | None = None
    changed = 0
    for i, msg in enumerate(messages):
        if i in skip or msg.get("role") != "tool":
            continue
        content = msg.get("content")
        if not isinstance(content, str) or len(content) < min_chars:
            continue
        # Live tool payloads can contain credentials or other secrets. This
        # adapter has no retrieval path, so persisting originals in CCR only
        # adds exposure, unbounded disk retention, and a semantic marker.
        try:
            result = compress_context(content, q, ccr=False, citations=False)
            new = result.compressed_text
            if not isinstance(new, str):
                continue
            screened = bool(getattr(result, "screened", False))
            if result.fail_open and not screened:
                continue
            if screened and len(new) > len(content):
                new = _FLAGGED_BLOCK_WITHHELD
            elif not screened and len(new) >= len(content):
                continue
        except Exception:  # Fail-open boundary: retain the original payload.
            continue
        if out is None:
            out = list(messages)
        out[i] = {**msg, "content": new}
        changed += 1
    return (out if out is not None else messages), changed


def query_facts_lost(before: list[dict[str, Any]], after: list[dict[str, Any]], query: str) -> bool:
    """True when distinctive query facts survived prune but not the summarizer.

    .. deprecated:: 1.4.0
        Kept for compatibility, with no runtime warning and no behaviour
        change. It re-scans every tool payload and the whole transcript (O(n^2)
        on long sessions) and the Hermes plugin no longer calls it: loss is
        bounded per result at demotion time instead of being re-checked after
        the summary. Do not use it on long transcripts.
    """
    raw_tool_evidence = [
        str(message.get("content") or "")
        for message in before
        if message.get("role") == "tool"
    ]
    normalised_tool_evidence = [
        preprocess_json(evidence, query or "") for evidence in raw_tool_evidence
    ]
    requirements_by_evidence = [
        _json_query_answer_requirements(evidence, query or "")
        for evidence in raw_tool_evidence
    ]
    tool_evidence = [
        (
            f"{query}\n" + "\n".join(sorted(answers))
            if answers
            else "" if booleans else normalised
        )
        for normalised, (answers, booleans) in zip(
            normalised_tool_evidence, requirements_by_evidence
        )
    ]
    pre = "\n".join(tool_evidence)
    post = "\n".join(
        str(message.get("content") or "")
        for message in after
        if message.get("role") != "user"
    )
    json_answers = {
        answer
        for answers, _booleans in requirements_by_evidence
        for answer in answers
    }
    boolean_requirements = {
        requirement
        for _answers, booleans in requirements_by_evidence
        for requirement in booleans
    }
    post_fold = post.casefold()
    if any(answer.casefold() not in post_fold for answer in json_answers):
        return True
    if any(
        not _boolean_requirement_satisfied(field, expected, post)
        for field, expected in boolean_requirements
    ):
        return True
    if _requests_full_preservation(query):
        return any(
            evidence.strip() and evidence.strip() not in post
            for evidence in normalised_tool_evidence
        )
    if not pre.strip():
        return False
    valid, _recall = _summary_preserves_required_facts(pre, post, query or "")
    return not valid


def bulky_tools_dropped(before: list[dict[str, Any]], after: list[dict[str, Any]]) -> bool:
    """True when no distinctive anchor from any bulky tool survives.

    .. deprecated:: 1.4.0
        Kept for compatibility, with no runtime warning and no behaviour
        change. It recomputes anchor sets for every bulky payload (O(n^2) on
        long sessions) and the Hermes plugin no longer calls it.
    """
    pre = [
        str(m.get("content") or "")
        for m in before
        if m.get("role") == "tool"
        and isinstance(m.get("content"), str)
        and len(m["content"]) >= MIN_TOOL_CHARS
    ]
    if not pre:
        return False
    post = "\n".join(
        str(message.get("content") or "")
        for message in after
        if message.get("role") != "user"
    )
    post_anchors = _distinctive_evidence_tokens(post)
    for evidence in pre:
        evidence_anchors = _distinctive_evidence_tokens(evidence)
        if not evidence_anchors or evidence_anchors.isdisjoint(post_anchors):
            return True
    return False
