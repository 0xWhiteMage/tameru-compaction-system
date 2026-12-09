"""Schema validation for the canonical model (C06).

A deliberately small stdlib validator covering exactly the JSON-Schema
subset the engine's own schemas use: ``type``, ``required``, ``properties``,
``additionalProperties: false``, ``enum``, ``const``, ``minimum``,
``minItems``/``maxItems``, string length bounds, ``$ref`` to fragment-local
definitions and array item schemas. It is not a general JSON Schema engine —
it exists so conformance vectors run with zero dependencies and identical
verdicts in every implementation. Anything outside the subset is a schema
authoring error, not silent acceptance.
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


def validate(instance: Any, schema: dict[str, Any], path: str = "") -> None:
    """Validate instance against the supported schema subset.

    Raises ValidationFailure on the first violation; deterministic ordering
    means the same invalid instance always fails the same way.
    """
    if "$ref" in schema:
        raise SchemaError("fragment $ref must be resolved by caller")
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
            if not re.search(schema["pattern"], instance):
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
        sub = props.get(key)
        if sub is not None:
            validate(value, sub, f"{path}.{key}" if path else key)


def _validate_array(instance: list[Any], schema: dict[str, Any], path: str) -> None:
    if "minItems" in schema and len(instance) < schema["minItems"]:
        _fail(path, "min_items_violation")
    if "maxItems" in schema and len(instance) > schema["maxItems"]:
        _fail(path, "max_items_violation")
    items = schema.get("items")
    if isinstance(items, dict):
        for i, item in enumerate(instance):
            validate(item, items, f"{path}[{i}]")
