"""Strict canonical-JSON parser for contract surfaces (C06).

The engine's cross-language contract: anything serialised into a receipt,
manifest, checkpoint or delta must parse under these rules on every platform.
The strict parser is the receiving half of ``foundation.canonical_json`` —
it rejects what the canonical writer would never emit:

* non-finite numbers — ``NaN``/``Infinity`` tokens and overflow such as
  ``1e309`` (JSON has no portable spelling for them);
* duplicate object keys (last-wins semantics are a cross-language hazard);
* floats in hashed positions — callers declare which fields feed digests,
  and canonical JSON requires integers there, since ``1`` and ``1.0``
  serialise differently across languages;
* lone surrogates — ``\\uXXXX`` escapes that do not form a valid pair are
  rejected, while valid pairs fold to the astral code point every conforming
  JSON reader must produce;
* inputs over ``MAX_INPUT_BYTES`` or nested deeper than ``MAX_DEPTH``, so a
  hostile document cannot exhaust memory or the C stack;
* trailing data and any non-object/array/scalar structure the stdlib would
  never produce.

The parser is stdlib-only and deterministic: same bytes, same result.
"""
from __future__ import annotations

import json
import math
import re
from typing import Any

#: Hard cap on input size, in bytes. Contract payloads are small documents;
#: anything larger is rejected before parsing rather than buffered.
MAX_INPUT_BYTES = 1_048_576

#: Hard cap on container nesting. Far below the interpreter recursion limit,
#: so post-parse walks stay iterative-safe and C-stack recursion cannot be
#: reached through legitimate structure.
MAX_DEPTH = 100


class CanonicalJSONError(ValueError):
    """One rejection class for every canonical-JSON violation.

    The message names the rule, never the payload content — receipts and
    error paths must not echo attacker-controlled bytes.
    """


def _reject_constant(token: str) -> None:
    raise CanonicalJSONError("non_finite_number")


def _parse_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise CanonicalJSONError("non_finite_number")
    return value


def _parse_int(token: str) -> int:
    try:
        return int(token)
    except ValueError as exc:
        raise CanonicalJSONError("integer_too_large") from exc


def _object_pairs_strict(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise CanonicalJSONError("duplicate_key")
        out[key] = value
    return out


def _clean_string(text: str) -> str:
    """Fold valid surrogate pairs to astral code points; reject lone ones.

    ``json.loads`` decodes each ``\\uXXXX`` escape independently, so a proper
    pair arrives as two surrogate code units. RFC 8259 defines the pair as
    one astral character — folding it here keeps the parsed value identical
    to what every conforming reader produces, while an unpaired surrogate is
    not a character at all and fails closed.
    """
    if not any(0xD800 <= ord(ch) <= 0xDFFF for ch in text):
        return text
    out: list[str] = []
    i = 0
    while i < len(text):
        cp = ord(text[i])
        if 0xD800 <= cp < 0xDC00:
            if i + 1 < len(text) and 0xDC00 <= ord(text[i + 1]) <= 0xDFFF:
                out.append(chr(0x10000 + ((cp - 0xD800) << 10) + ord(text[i + 1]) - 0xDC00))
                i += 2
                continue
            raise CanonicalJSONError("lone_surrogate")
        if 0xDC00 <= cp <= 0xDFFF:
            raise CanonicalJSONError("lone_surrogate")
        out.append(text[i])
        i += 1
    return "".join(out)


def _clean_strings(obj: Any) -> Any:
    """Apply ``_clean_string`` to every string and object key in the tree.

    Keys are cleaned too: ``\\uXXXX`` escapes work identically there, and two
    distinct raw keys can fold to the same astral character, so duplicate
    detection runs again on the cleaned keys.
    """
    if isinstance(obj, str):
        return _clean_string(obj)
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for key, value in obj.items():
            clean_key = _clean_string(key)
            if clean_key in out:
                raise CanonicalJSONError("duplicate_key")
            out[clean_key] = _clean_strings(value)
        return out
    if isinstance(obj, list):
        return [_clean_strings(item) for item in obj]
    return obj


def _check_depth(obj: Any) -> None:
    """Reject container nesting beyond ``MAX_DEPTH`` without recursion."""
    stack: list[tuple[Any, int]] = []
    if isinstance(obj, (dict, list)):
        stack.append((obj, 1))
    while stack:
        value, depth = stack.pop()
        if depth > MAX_DEPTH:
            raise CanonicalJSONError("nesting_too_deep")
        children = value.values() if isinstance(value, dict) else value
        for child in children:
            if isinstance(child, (dict, list)):
                stack.append((child, depth + 1))


#: Only the structural characters the depth pre-scan cares about; ``\\.``
#: consumes an escape pair atomically so the character after a backslash
#: can never be mistaken for a string delimiter. The regex skips
#: everything else in C, so the scan stays O(N) on hostile input.
_DEPTH_CHARS_RE = re.compile(r'\\.|["{}\[\]]', re.DOTALL)


def _check_raw_depth(data: str) -> None:
    """Reject container nesting beyond ``MAX_DEPTH`` before ``json.loads``.

    Iterative and string/escape aware, so a nesting bomb fails closed without
    reaching the C scanner's recursion at all. Runs on the decoded text:
    scanning raw bytes would miscount UTF-16/32 input, where a multibyte
    unit's low byte can alias a structural ASCII byte.
    """
    depth = 0
    in_string = False
    for match in _DEPTH_CHARS_RE.finditer(data):
        ch = match.group(0)
        if in_string:
            if ch == '"':
                in_string = False
        elif ch == '"':
            in_string = True
        elif ch == "[" or ch == "{":
            depth += 1
            if depth > MAX_DEPTH:
                raise CanonicalJSONError("nesting_too_deep")
        elif ch == "]" or ch == "}":
            depth -= 1


def strict_loads(data: str | bytes) -> Any:
    """Parse JSON under the canonical contract's strictness rules.

    Rejects non-finite numbers (``NaN``/``Infinity`` tokens and overflow such
    as ``1e309``), duplicate keys, lone surrogates, inputs over
    ``MAX_INPUT_BYTES``, nesting beyond ``MAX_DEPTH`` and integers beyond the
    interpreter's conversion limit — always as ``CanonicalJSONError``, never a
    bare ``RecursionError`` or ``ValueError``.
    """
    if not isinstance(data, (str, bytes)):
        raise CanonicalJSONError("malformed_json")
    if isinstance(data, str):
        if len(data) > MAX_INPUT_BYTES:
            raise CanonicalJSONError("input_too_large")
        if len(data.encode("utf-8", "surrogatepass")) > MAX_INPUT_BYTES:
            raise CanonicalJSONError("input_too_large")
    elif len(data) > MAX_INPUT_BYTES:
        raise CanonicalJSONError("input_too_large")
    if isinstance(data, bytes):
        # Decode exactly as ``json.loads`` will (same ``detect_encoding``),
        # so the pre-scan sees the same text the parser does. Undecodable
        # input skips the scan — ``json.loads`` reports it below.
        try:
            depth_text = data.decode(
                json.detect_encoding(data), "surrogatepass")
        except (UnicodeDecodeError, LookupError):
            depth_text = None
        if depth_text is not None:
            _check_raw_depth(depth_text)
    else:
        _check_raw_depth(data)
    try:
        obj = json.loads(
            data,
            parse_constant=_reject_constant,
            parse_float=_parse_float,
            parse_int=_parse_int,
            object_pairs_hook=_object_pairs_strict,
        )
    except CanonicalJSONError:
        raise
    except RecursionError as exc:
        raise CanonicalJSONError("nesting_too_deep") from exc
    except json.JSONDecodeError as exc:
        raise CanonicalJSONError("malformed_json") from exc
    except UnicodeDecodeError as exc:
        raise CanonicalJSONError("malformed_encoding") from exc
    _check_depth(obj)
    return _clean_strings(obj)


def _walk_hashed_paths(obj: Any, prefix: tuple[str, ...], hashed: frozenset[tuple[str, ...]]) -> None:
    if prefix in hashed or (len(prefix) == 0 and () in hashed):
        if isinstance(obj, float):
            raise CanonicalJSONError("non_integer_hashed_field")
    if isinstance(obj, dict):
        for key, value in obj.items():
            _walk_hashed_paths(value, prefix + (key,), hashed)
    elif isinstance(obj, list):
        for item in obj:
            _walk_hashed_paths(item, prefix + ("[]",), hashed)


def validate_hashed_integers(obj: Any, hashed_fields: frozenset[tuple[str, ...]]) -> None:
    """Reject floats anywhere the caller marks as digest input.

    ``hashed_fields`` holds dotted paths as tuples; the element ``"[]"``
    descends into every list item. Booleans pass (they are integers in JSON
    schema terms only when the schema says so — the schema layer decides).
    """
    _walk_hashed_paths(obj, (), hashed_fields)


def reject_floats(obj: Any) -> None:
    """Strictest form: no floats anywhere (for fully integer contracts)."""
    if isinstance(obj, float):
        raise CanonicalJSONError("float_not_allowed")
    if isinstance(obj, dict):
        for value in obj.values():
            reject_floats(value)
    elif isinstance(obj, list):
        for item in obj:
            reject_floats(item)
