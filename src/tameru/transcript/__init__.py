"""Transcript envelope (C05) — strangler S10a package conversion.

The flat ``transcript.py`` module's content lives in ``transcript/prune.py``;
this package init reproduces the exact flat-module surface so every
``from tameru.transcript import X`` consumer resolves byte-identically.
"""
from __future__ import annotations

from .prune import (
    GENERIC_WORDS as GENERIC_WORDS,
    MIN_TOOL_CHARS as MIN_TOOL_CHARS,
    PROTECT_LAST_TOOL as PROTECT_LAST_TOOL,
    _ASCII_WORD_RE as _ASCII_WORD_RE,
    _CLEAN_WINDOW_MIN as _CLEAN_WINDOW_MIN,
    _DATA_URI_RE as _DATA_URI_RE,
    _FLAGGED_BLOCK_WITHHELD as _FLAGGED_BLOCK_WITHHELD,
    _LONG_TOKEN_RE as _LONG_TOKEN_RE,
    _PRESERVATION_OBJECTS as _PRESERVATION_OBJECTS,
    _PRESERVATION_QUANTIFIERS as _PRESERVATION_QUANTIFIERS,
    _PRESERVATION_VERBS as _PRESERVATION_VERBS,
    _QUERY_ARG_CHARS as _QUERY_ARG_CHARS,
    _QUERY_ARG_JSON_CHARS as _QUERY_ARG_JSON_CHARS,
    _QUERY_MAX_DEPTH as _QUERY_MAX_DEPTH,
    _QUERY_MAX_NODES as _QUERY_MAX_NODES,
    _QUERY_PART_CHARS as _QUERY_PART_CHARS,
    _SUMMARY_STRUCTURED_TOKEN_RE as _SUMMARY_STRUCTURED_TOKEN_RE,
    _TEXT_PART_TYPES as _TEXT_PART_TYPES,
    _arg_leaves as _arg_leaves,
    _boolean_requirement_satisfied as _boolean_requirement_satisfied,
    _call_id_variants as _call_id_variants,
    _call_name_and_args as _call_name_and_args,
    _call_signature as _call_signature,
    _clean_query_text as _clean_query_text,
    _detect_json_payloads as _detect_json_payloads,
    _distinctive_evidence_tokens as _distinctive_evidence_tokens,
    _extract_entities as _extract_entities,
    _extract_terms as _extract_terms,
    _find_tool_call as _find_tool_call,
    _id_variants as _id_variants,
    _json_query_answer_requirements as _json_query_answer_requirements,
    _json_query_answers as _json_query_answers,
    _json_query_needles as _json_query_needles,
    _nfkc as _nfkc,
    _pending_tool_calls as _pending_tool_calls,
    _requests_full_preservation as _requests_full_preservation,
    _selector_patterns as _selector_patterns,
    _split_cjk_edges as _split_cjk_edges,
    _string_leaves as _string_leaves,
    _summary_preserves_required_facts as _summary_preserves_required_facts,
    _tool_calls as _tool_calls,
    apply_extractive_tool_prune as apply_extractive_tool_prune,
    build_query as build_query,
    build_selector_query as build_selector_query,
    bulky_tools_dropped as bulky_tools_dropped,
    compress_context as compress_context,
    last_user_text as last_user_text,
    preprocess_json as preprocess_json,
    query_facts_lost as query_facts_lost,
    task_query as task_query,
    text_of as text_of,
    trajectory_gate as trajectory_gate,
)

import json as json
import re as re
from typing import Any as Any
from collections.abc import Callable as Callable
