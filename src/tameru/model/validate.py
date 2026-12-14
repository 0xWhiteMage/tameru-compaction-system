"""Schema validation for the canonical model (C06).

A deliberately small stdlib validator covering exactly the JSON-Schema
subset the engine's own schemas use: ``type``, ``required``, ``properties``,
``additionalProperties: false``, ``enum``, ``const``, ``minimum``,
``minItems``/``maxItems``, string length bounds, ``if``/``then``/``else``
conditionals and array item schemas. It is not a general JSON Schema engine —
it exists so conformance vectors run with zero dependencies and identical
verdicts in every implementation. Anything outside the subset — an unknown
keyword, a non-``false`` ``additionalProperties``, a dangling ``then`` or
``else``, a ``$ref`` or a malformed subschema — is a schema authoring error,
not silent acceptance.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, cast


class SchemaError(ValueError):
    """A schema document itself is malformed or uses unsupported features."""


class ValidationFailure(ValueError):
    """An instance violates the schema. The message names the rule and path,
    never the offending content."""


_TYPE_CHECKS = {
    "object": lambda v: isinstance(v, dict),
    "array": lambda v: isinstance(v, list),
    "string": lambda v: isinstance(v, str),
    "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
    "boolean": lambda v: isinstance(v, bool),
    "null": lambda v: v is None,
}


def load_schema(name: str) -> dict[str, Any]:
    """Load a bundled schema by its short name, e.g. ``receipt/2``."""
    fname = "tameru." + name.replace("/", "-") + ".json"
    path = Path(__file__).with_name("schemas") / fname
    return cast(dict[str, Any], json.loads(path.read_text(encoding="utf-8")))


def _fail(path: str, rule: str) -> None:
    raise ValidationFailure(f"{rule} at {path or '$'}")


def _pattern_matches(pattern: str, instance: str) -> bool:
    """``re.search`` under ECMA-262 ``$`` semantics.

    JSON Schema ``pattern`` is ECMA-262, where ``$`` matches only at the very
    end of input; Python's ``$`` also matches before a trailing ``\\n``, which
    would let e.g. a digest with a trailing newline pass vectors every other
    implementation rejects. Unescaped ``$`` anchors outside character classes
    are rewritten to ``\\Z``; ``\\$``, class members and ``^`` are untouched.
    A malformed pattern is a schema authoring error, not a match failure.
    """
    out: list[str] = []
    in_class = False
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\":
            out.append(pattern[i : i + 2])
            i += 2
            continue
        if ch == "[":
            in_class = True
            out.append(ch)
            i += 1
            if i < len(pattern) and pattern[i] == "^":
                out.append("^")
                i += 1
            if i < len(pattern) and pattern[i] == "]":
                out.append("]")
                i += 1
            continue
        if ch == "]" and in_class:
            in_class = False
        out.append("\\Z" if ch == "$" and not in_class else ch)
        i += 1
    try:
        return re.search("".join(out), instance) is not None
    except re.error as exc:
        raise SchemaError("invalid_pattern") from exc


#: Every keyword the bundled schemas may use: the validation subset above
#: plus the annotation keywords they carry. Anything else — including ``$ref``,
#: ``anyOf`` or ``patternProperties`` — is rejected as an authoring error.
_SUPPORTED_KEYWORDS = frozenset({
    "$id", "$schema", "description", "title",
    "additionalProperties", "const", "else", "enum", "if", "items",
    "maxItems", "maxLength", "maximum", "minItems", "minLength", "minimum",
    "pattern", "properties", "required", "then", "type",
})

#: Keywords whose value must itself be a schema object.
_SCHEMA_KEYWORDS = ("properties", "if", "then", "else", "items")

#: Keywords whose value must be an array.
_ARRAY_KEYWORDS = ("enum", "required")


def _check_schema_form(schema: dict[str, Any]) -> None:
    """Reject schemas outside the supported subset before any instance check."""
    unsupported = sorted(set(schema) - _SUPPORTED_KEYWORDS)
    if unsupported:
        raise SchemaError("unsupported_keyword:" + ",".join(unsupported))
    if schema.get("additionalProperties", False) is not False:
        raise SchemaError("additionalProperties must be false when present")
    for key in _SCHEMA_KEYWORDS:
        if key in schema and not isinstance(schema[key], dict):
            raise SchemaError(f"{key} must be a schema object")
    for key in _ARRAY_KEYWORDS:
        if key in schema and not isinstance(schema[key], list):
            raise SchemaError(f"{key} must be an array")
    if "type" in schema and not isinstance(schema["type"], (str, list)):
        raise SchemaError("type must be a string or array")
    if ("then" in schema or "else" in schema) and "if" not in schema:
        raise SchemaError("then/else require if")


def validate(instance: Any, schema: dict[str, Any], path: str = "") -> None:
    """Validate instance against the supported schema subset.

    Raises ValidationFailure on the first violation; deterministic ordering
    means the same invalid instance always fails the same way. Raises
    SchemaError when the schema itself uses unsupported features.
    """
    if not isinstance(schema, dict):
        raise SchemaError("schema_not_object")
    if "$ref" in schema:
        raise SchemaError("fragment $ref must be resolved by caller")
    _check_schema_form(schema)
    if "const" in schema and instance != schema["const"]:
        _fail(path, "const_mismatch")
    if "enum" in schema and instance not in schema["enum"]:
        _fail(path, "enum_violation")
    types = schema.get("type")
    if isinstance(types, str):
        types = [types]
    if types:
        if not any(t in _TYPE_CHECKS and _TYPE_CHECKS[t](instance) for t in types):
            _fail(path, "type_mismatch")
        if not isinstance(instance, (dict, list)):
            _scalar_bounds(instance, schema, path)
    if "if" in schema:
        try:
            validate(instance, schema["if"], path)
        except ValidationFailure:
            if "else" in schema:
                validate(instance, schema["else"], path)
        else:
            if "then" in schema:
                validate(instance, schema["then"], path)
    if isinstance(instance, dict):
        _validate_object(instance, schema, path)
    elif isinstance(instance, list):
        _validate_array(instance, schema, path)


def _scalar_bounds(instance: Any, schema: dict[str, Any], path: str) -> None:
    if isinstance(instance, bool):
        return
    if isinstance(instance, (int, float)):
        if "minimum" in schema and instance < schema["minimum"]:
            _fail(path, "minimum_violation")
        if "maximum" in schema and instance > schema["maximum"]:
            _fail(path, "maximum_violation")
    if isinstance(instance, str):
        if "minLength" in schema and len(instance) < schema["minLength"]:
            _fail(path, "min_length_violation")
        if "maxLength" in schema and len(instance) > schema["maxLength"]:
            _fail(path, "max_length_violation")
        if "pattern" in schema:
            if not _pattern_matches(schema["pattern"], instance):
                _fail(path, "pattern_violation")


def _validate_object(instance: dict[str, Any], schema: dict[str, Any], path: str) -> None:
    props = schema.get("properties", {})
    for req in schema.get("required", []):
        if req not in instance:
            _fail(path, "required_missing")
    if schema.get("additionalProperties") is False:
        for key in instance:
            if key not in props:
                _fail(path, "additional_property")
    for key, value in instance.items():
        if key in props:
            validate(value, props[key], f"{path}.{key}" if path else key)


def _validate_array(instance: list[Any], schema: dict[str, Any], path: str) -> None:
    if "minItems" in schema and len(instance) < schema["minItems"]:
        _fail(path, "min_items_violation")
    if "maxItems" in schema and len(instance) > schema["maxItems"]:
        _fail(path, "max_items_violation")
    items = schema.get("items")
    if isinstance(items, dict):
        for i, item in enumerate(instance):
            validate(item, items, f"{path}[{i}]")
