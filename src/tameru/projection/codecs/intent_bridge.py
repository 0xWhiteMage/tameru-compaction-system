"""``IntentState`` → ``StructuredPayload`` bridge (C18a modal composition).

The bridge composes the canonical intent state into the structured
checkpoint any codec can render, with modal operators made explicit as
line prefixes.  It is a pure function: it never fabricates record text,
never infers prohibition polarity from prose, and never emits host-local
permission data.

Operator mapping (deterministic, kind/status-driven):

===================  ==================================================
record shape         composed line
===================  ==================================================
``goal`` current     the payload goal field (multiple active goal texts
                     join with ``\\n`` — concatenated, never dropped)
``constraint``       ``MUST <text>`` — or ``NOT <text>`` when the caller
                     marks the record in ``prohibition_ids``. Caller-marked
                     ``conditional_ids`` take outer precedence and emit
                     ``IF <text>``; a record in both sets emits
                     ``IF NOT <text>`` (the bridge never guesses polarity or
                     conditionality from wording)
``plan_dependency``  ``AFTER <text>``
``hypothesis``       ``HYP <text>``
``proposed`` status  ``HYP <text>`` — an unconfirmed claim, whatever kind
``complete``         ``DONE <text>`` when the record carries evidence,
                     otherwise ``HYP <text>`` — completion without
                     evidence is an unsupported claim, not a fact
terminal status      ``INVALID <text>`` — ``superseded``/``retracted``/
``invalidated`` stay visible so superseded pins lose their pull
``evidence`` kind    ``REF <text>`` carrying the record's own refs
``permission_ref``   excluded by construction — host-local grants never
                     cross into checkpoints (mirrors HandoffCheckpoint)
===================  ==================================================

Every line carrying evidence ends with the inline suffix ``(ev:a ev:b)``:
inline ``ev:`` citations are what keeps reference binding exact for the
reading model — sigil-prefixed or bare-id references measurably break
extraction.  Tasks render in ``open_tasks`` as plain text (they are
actions, not claims).  Active ``decision``/``fact`` records render as
plain statements in ``decisions``.

Provenance discipline: record text comes only from the caller-supplied
``summaries`` mapping.  When ``record.payload_digest`` is non-empty the
summary is emitted only if ``sha256_text(summary)`` matches it; otherwise
the record degrades to an opaque ``[unverified record <id>]`` marker —
never dropped silently, never invented.  Versioned records can supply
per-version text under ``f"{record_id}#{payload_digest}"``; when present
that key is authoritative for that version, otherwise the legacy
``record_id`` key is used.  Closed versions without matching text still
render their operator-prefixed lineage marker.
"""
from __future__ import annotations

from collections.abc import Mapping

from ...foundation.digest import sha256_text
from ...intent.state import IntentRecord, IntentState
from .structured import StructuredPayload, VerbatimSpan

MODAL_OPERATORS: tuple[str, ...] = (
    "MUST",
    "NOT",
    "IF",
    "AFTER",
    "DONE",
    "HYP",
    "INVALID",
    "REF",
)

_TERMINAL = frozenset({"superseded", "retracted", "invalidated"})
_RESERVED_EXTRA_KEYS = frozenset({"conflicts", "needs_clarification"})


def _verified_text(
    record: IntentRecord, summaries: Mapping[str, str]
) -> str | None:
    """Caller-supplied record text, or ``None`` when it cannot be verified.

    A non-empty ``payload_digest`` binds the summary byte-exactly. Callers
    may supply a digest-qualified summary under
    ``f"{record_id}#{payload_digest}"`` so multiple versions of one
    ``record_id`` can each carry their own verified text; when that key is
    present it is authoritative for that version (no fallback to the
    ambiguous record-id key on mismatch). Otherwise the legacy
    ``record_id`` key is consulted. An empty digest means the host never
    committed one, so the host-supplied summary stands on its own authority.
    Missing summaries never verify.
    """
    qualified_key = (
        f"{record.record_id}#{record.payload_digest}"
        if record.payload_digest
        else None
    )
    text: str | None
    if qualified_key is not None and qualified_key in summaries:
        text = summaries[qualified_key]
    else:
        text = summaries.get(record.record_id)
    if text is None:
        return None
    if record.payload_digest and sha256_text(text) != record.payload_digest:
        return None
    return text


def _line(
    record: IntentRecord,
    text: str,
    prohibition_ids: frozenset[str],
    conditional_ids: frozenset[str] = frozenset(),
) -> str:
    """Compose the operator-prefixed atomic line for one record version."""
    if not record.current or record.status in _TERMINAL:
        op = "INVALID"
    elif record.status == "complete":
        op = "DONE" if record.evidence else "HYP"
    elif record.status == "proposed":
        op = "HYP"
    elif record.kind == "hypothesis":
        op = "HYP"
    elif record.kind == "plan_dependency":
        op = "AFTER"
    elif record.kind == "constraint":
        # Conditional classification is explicit (never guessed from prose).
        # Conditional takes outer precedence over prohibition: a record in
        # both sets renders ``IF NOT <text>`` so neither fact is dropped.
        if record.record_id in conditional_ids:
            op = "IF NOT" if record.record_id in prohibition_ids else "IF"
        else:
            op = "NOT" if record.record_id in prohibition_ids else "MUST"
    elif record.kind == "evidence":
        op = "REF"
    else:
        op = ""
    body = f"{op} {text}" if op else text
    if record.evidence:
        body = f"{body} ({' '.join(record.evidence)})"
    return body


def intent_state_to_payload(
    state: IntentState,
    *,
    checkpoint_id: str,
    summaries: Mapping[str, str],
    prohibition_ids: frozenset[str] = frozenset(),
    conditional_ids: frozenset[str] = frozenset(),
    include_closed: bool = True,
    verbatim_spans: tuple[VerbatimSpan, ...] = (),
    extra_fields: tuple[tuple[str, str], ...] = (),
) -> StructuredPayload:
    """Project ``state`` into a codec-ready :class:`StructuredPayload`.

    ``summaries`` maps either ``record_id`` or the per-version key
    ``f"{record_id}#{payload_digest}"`` to host-held record text (the same
    text whose digest the record committed); digest-qualified keys take
    precedence for that version.  ``prohibition_ids`` marks NOT constraints
    and ``conditional_ids`` marks IF constraints; conditional takes outer
    precedence and overlap renders ``IF NOT``.  ``include_closed`` keeps
    non-current record versions visible as ``INVALID`` lines; callers that
    pre-trim history may disable it.  ``extra_fields`` must not use the
    reserved keys ``conflicts``/``needs_clarification`` — the bridge owns
    them so contested state is never silently flattened.
    """
    constraints: list[str] = []
    decisions: list[str] = []
    open_tasks: list[str] = []
    evidence_refs: list[str] = []
    goal_parts: list[str] = []
    seen_lines: set[str] = set()
    seen_refs: set[str] = set()

    def emit(section: list[str], record: IntentRecord, text: str | None) -> None:
        # kind/status/evidence are STRUCTURAL metadata committed by the
        # reducer — they stay honest even when the record text cannot be
        # digest-verified, so the operator prefix (and any evidence
        # citations) still attach to the opaque marker: an invalidated
        # record degrades to ``INVALID [unverified record x]``, never to
        # a bare marker indistinguishable from an active one.
        body = _line(
            record,
            text if text is not None
            else f"[unverified record {record.record_id}]",
            prohibition_ids,
            conditional_ids,
        )
        if body not in seen_lines:
            seen_lines.add(body)
            section.append(body)
        for ref in record.evidence:
            if ref not in seen_refs:
                seen_refs.add(ref)
                evidence_refs.append(ref)

    for record in state.records:
        if record.kind == "permission_ref":
            continue  # host-local grants never cross, not even as markers
        if not record.current and not include_closed:
            continue
        text = _verified_text(record, summaries)
        if record.kind == "goal":
            if (
                record.current
                and record.status not in _TERMINAL
                and record.status != "proposed"
            ):
                goal_parts.append(
                    text if text is not None
                    else f"[unverified record {record.record_id}]")
                # the goal field itself stays byte-exact (no inline
                # citation mutation), but the record's evidence still
                # binds into the payload reference list
                for ref in record.evidence:
                    if ref not in seen_refs:
                        seen_refs.add(ref)
                        evidence_refs.append(ref)
            else:
                # Proposed goals (and closed/terminal goal versions) are
                # unconfirmed/lineage records, not the active goal; emit
                # them through the operator mapping so proposed -> HYP.
                emit(decisions, record, text)
            continue
        if record.kind == "evidence":
            if record.record_id not in seen_refs:
                seen_refs.add(record.record_id)
                evidence_refs.append(record.record_id)
            emit(decisions, record, text)
            continue
        if record.kind in ("constraint", "plan_dependency"):
            emit(constraints, record, text)
        elif record.kind == "task":
            if record.status in _TERMINAL or record.status == "complete":
                emit(decisions, record, text)
            else:
                emit(open_tasks, record, text)
        else:  # decision, fact, hypothesis
            emit(decisions, record, text)

    extras: list[tuple[str, str]] = []
    for pair in extra_fields:
        key = pair[0]
        if key in _RESERVED_EXTRA_KEYS:
            raise ValueError(f"extra_fields key {key!r} is reserved for the bridge")
        extras.append((pair[0], pair[1]))
    if state.conflicts:
        extras.append((
            "conflicts",
            ",".join(c.conflict_id for c in state.conflicts),
        ))
    if state.needs_clarification:
        extras.append(("needs_clarification", "true"))

    return StructuredPayload(
        checkpoint_id=checkpoint_id,
        branch=state.branch,
        revision=state.revision,
        goal="\n".join(goal_parts),
        constraints=tuple(constraints),
        decisions=tuple(decisions),
        open_tasks=tuple(open_tasks),
        evidence_refs=tuple(evidence_refs),
        verbatim_spans=verbatim_spans,
        extra_fields=tuple(extras),
    )
