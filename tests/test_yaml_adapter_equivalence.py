"""Randomised structural invariants for the bounded YAML adapter.

The 1.10.0 linear rewrite was originally differential-tested against a verbatim
copy of the older per-match scanning implementation. The adapter has since
intentionally changed record selection for nested sequences, indentationless
sequences, comments and record identity, so byte-for-byte equivalence with that
reference is no longer the contract. This file now fuzzes structurally valid
YAML-shaped input for the invariants that remain: deterministic source-only
selection, fail-open exactness, and preservation of direct content matches.
"""
from __future__ import annotations

import random
import re

from tameru import format_adapters as fa
from tameru.format_adapters import _contains_selector

WORDS = ["alpha", "beta", "gamma", "delta", "name", "port", "host", "limit", "retries", "timeout"]
_GAP_RE = re.compile(r"\[\d+/\d+\]")


def _value(rng: random.Random) -> str:
    return rng.choice(WORDS) + (str(rng.randrange(4)) if rng.random() < 0.5 else "")


def _document(rng: random.Random) -> str:
    """Small structurally valid YAML subset: mappings, sequences, blanks/comments."""
    lines: list[str] = []
    for index in range(rng.randint(5, 15)):
        kind = rng.randrange(4)
        value = _value(rng)
        if kind == 0:
            lines.append(f"k{index}: {value}")
        elif kind == 1:
            lines.extend((f"k{index}:", f"  x{index}: {value}", f"  y{index}: {_value(rng)}"))
        elif kind == 2:
            lines.extend(
                (
                    f"k{index}:",
                    f"  - x{index}: {value}",
                    f"    y{index}: {_value(rng)}",
                    f"  - x{index}b: {_value(rng)}",
                )
            )
        else:
            lines.extend((f"k{index}:", f"  - {value}", f"  - {_value(rng)}"))
        if rng.random() < 0.15:
            lines.append("")
        if rng.random() < 0.15:
            lines.append("# " + rng.choice(WORDS))
    return "\n".join(lines) + "\n"


def _output_source_lines(output: str) -> list[str]:
    return [line for line in output.splitlines() if not _GAP_RE.fullmatch(line)]


def _is_subsequence(lines: list[str], source: list[str]) -> bool:
    position = 0
    for line in lines:
        try:
            position = source.index(line, position) + 1
        except ValueError:
            return False
    return True


def test_the_bounded_adapter_preserves_valid_yaml_match_evidence():
    applied = 0
    hits = 0
    for seed in range(1500):
        rng = random.Random(seed)
        text = _document(rng)
        selectors = tuple(rng.sample(WORDS, rng.randint(1, 2)))
        marker = (lambda omitted, total: f"[{omitted}/{total}]") if rng.random() < 0.3 else None
        lines = text.splitlines()
        content_matches = [
            line
            for line in lines
            if line.strip() and not line.lstrip().startswith("#") and _contains_selector(line, selectors)
        ]
        if not content_matches:
            continue
        hits += 1

        result = fa._adapt_yaml(text, selectors, None, marker)
        repeated = fa._adapt_yaml(text, selectors, None, marker)
        assert (result.applied, result.text, result.total_records, result.kept_records, result.reason) == (
            repeated.applied,
            repeated.text,
            repeated.total_records,
            repeated.kept_records,
            repeated.reason,
        ), (seed, text, selectors)

        if not result.applied:
            assert result.text == text, (seed, text, selectors)
            continue

        applied += 1
        source_lines = _output_source_lines(result.text)
        assert _is_subsequence(source_lines, lines), (seed, text, result.text, selectors)
        for line in content_matches:
            assert line in source_lines, (seed, line, text, result.text, selectors)
        assert 0 < result.kept_records <= result.total_records

    assert hits > 1000
    assert applied > 1000
