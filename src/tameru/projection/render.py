"""Stable-prefix projection renderer (C11, WP-P1-04).

``render`` produces the canonical message list a host/model actually sees,
in a fixed three-section layout so prefix caches survive append-only state
growth:

1. ``stable_prefix`` — system prompt, tool-schema declaration (verbatim
   order), pinned constraints (byte-exact, caller order) and the active
   state snapshot frozen at the last consolidation;
2. ``history_window`` — the recent-turns envelope validated through C05
   pairing (tool_call/tool_result never split, multimodal parts untouched,
   ``reasoning_opaque`` re-checked against the target provider so
   cross-provider transfer declines) plus attached evidence snippets;
3. ``sparse_state_notes`` — append-only tail: adding a note leaves the
   entire stable prefix AND history window byte-identical.

``layout_map`` records per-section message/char bounds and SHA-256 digests;
``Projection.digest`` binds prefix inputs plus every message (opaque parts
by digest handle — the blob itself never enters the digest).
"""
from __future__ import annotations

import unicodedata
from dataclasses import dataclass
from typing import Any

from ..evidence.references import EvidenceRef
from ..foundation.digest import sha256_canonical, sha256_text
from ..foundation.unicode_profile import is_default_ignorable
from ..model.authority import Authority
from ..model.records import Checkpoint
from ..transcript import envelope as _envelope
from ..transcript import pairing as _pairing

_MESSAGE = _envelope.Message
_PART = _envelope.Part


@dataclass(frozen=True)
class PrefixInputs:
    """The declared prefix inputs — any change is a full invalidation."""

    system_prompt: str
    tool_schemas: tuple[str, ...]
    chat_template_id: str
    tokenizer_id: str

    def digest(self) -> str:
        return sha256_canonical({
            "system_prompt": self.system_prompt,
            "tool_schemas": list(self.tool_schemas),
            "chat_template_id": self.chat_template_id,
            "tokenizer_id": self.tokenizer_id,
        })


@dataclass(frozen=True)
class RenderTarget:
    """The host/model/template/tokenizer this projection renders for."""

    provider: str
    model: str
    chat_template_id: str
    tokenizer_id: str
    cache_block_size: int = 16
    consolidated_revision: int | None = None


@dataclass(frozen=True)
class PinnedItem:
    """Protected content rendered byte-exact — never normalised."""

    record_id: str
    text: str
    authority: str = "user_pin"


@dataclass(frozen=True)
class StateNote:
    """A sparse state note; consolidated into the prefix only on rebuild.

    ``authority`` is the note source's ADR-007 lattice label — the renderer
    never promotes a note above it.
    """

    record_id: str
    kind: str
    status: str
    summary: str
    revision: int
    authority: str
    evidence_refs: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        Authority.parse(self.authority)
        # revision formats unescaped into the |-delimited note line, so
        # it must be a real non-negative int — a crafted string would
        # inject raw pipe/newline content past the field escaping.
        if (
            isinstance(self.revision, bool)
            or not isinstance(self.revision, int)
            or self.revision < 0
        ):
            raise ValueError("revision is a non-negative int")
        for name in ("record_id", "kind", "status", "summary"):
            if not isinstance(getattr(self, name), str):
                raise ValueError(f"{name} is a string")
        if not isinstance(self.evidence_refs, tuple) or not all(
            isinstance(ref, str) for ref in self.evidence_refs
        ):
            raise ValueError("evidence_refs is a tuple of strings")


@dataclass(frozen=True)
class EvidenceSnippet:
    """A structured C07 evidence view attached as reference context."""

    ref: EvidenceRef
    text: str
    minimal_value: str | None = None


@dataclass(frozen=True)
class EvidenceView:
    """Everything projection needs from the evidence/state planes."""

    pinned: tuple[PinnedItem, ...] = ()
    active_snapshot: tuple[StateNote, ...] = ()
    sparse_notes: tuple[StateNote, ...] = ()
    snippets: tuple[EvidenceSnippet, ...] = ()


@dataclass(frozen=True)
class LayoutSection:
    """One layout-map entry: message bounds, char bounds, section digest."""

    name: str
    start_message: int
    end_message: int
    start_char: int
    end_char: int
    digest: str


@dataclass(frozen=True)
class Projection:
    """The rendered projection: messages, digest, layout, declared inputs."""

    messages: tuple[_envelope.Message, ...]
    digest: str
    layout_map: tuple[LayoutSection, ...]
    prefix_inputs: PrefixInputs
    target: RenderTarget
    checkpoint_id: str
    branch: str
    consolidated_revision: int
    # sha256_text of each history message the projection could not
    # represent, in envelope order — omissions are evidence, never
    # silent, and never part of ``digest``.
    omitted: tuple[str, ...] = ()


def _system_text(text: str) -> _envelope.Message:
    return _MESSAGE(
        role="system",
        parts=(_PART.text_part(
            text, provenance="host_injected", authority="system"),))


def _authority_render(authority: str) -> tuple[str, str]:
    """``(role, provenance)`` for standalone state/evidence content.

    The rendered role never exceeds the declared authority: system and
    developer state keep their roles, the user plane stays ``user``, and
    assistant stays ``assistant``. Content below ``user`` — ``tool``,
    ``observation``, ``observation_untrusted`` — has NO honest standalone
    role: every provider wire maps roles to authority ceilings and drops
    the part's own label, so rendering it as ``user`` would promote
    untrusted output into user authority. Standalone snippets have no
    provider tool pairing to carry them, so they DECLINE — the caller
    fails open rather than launder the authority.
    """
    if authority == "system":
        return "system", "host_injected"
    if authority == "developer":
        return "developer", "host_injected"
    if authority in ("user_pin", "user"):
        return "user", "user_authored"
    if authority == "assistant":
        return "assistant", "model_generated"
    raise ValueError(
        f"standalone content at {authority!r} authority has no honest "
        "provider role — decline rather than promote to user")


# ZWJ / ZWNJ are the sole default-ignorable exceptions — they carry
# legitimate meaning in emoji sequences and Indic shaping.  Everything
# else Cf (or in the shared Unicode Default_Ignorable_Code_Point table,
# including non-Cf invisibles like CGJ, variation selectors and Hangul
# fillers) is invisible or display-reordering inside a rendered field.
_JOINER_EXEMPT = frozenset({chr(0x200C), chr(0x200D)})


def _field_needs_escape(ch: str) -> bool:
    code = ord(ch)
    if ch in ("|", "\\") or code < 0x20 or 0x7F <= code <= 0x9F:
        return True
    if code in (0x2028, 0x2029):
        return True
    if ch in _JOINER_EXEMPT:
        return False
    return unicodedata.category(ch) == "Cf" or is_default_ignorable(ch)


def _escape_field(value: str, escape_comma: bool = False) -> str:
    """Neutralise one ``|``-delimited note/snippet field: backslash,
    control characters, every ``str.splitlines`` break, bidirectional /
    zero-width format characters and the field separator itself become
    ``\\\\``/``\\xNN``/``\\uNNNN`` escapes (``\\UNNNNNNNN`` above the
    BMP, keeping the form unambiguous at every width), so hostile
    content can never inject extra lines, shift fields, or hide behind
    invisible or display-reordering characters.  The escaping is
    injective — a literal ``\\`` in the input doubles, so no two
    distinct inputs ever render identically.  ``escape_comma`` also
    escapes ``,`` for comma-joined sub-fields.  Ordinary printable text
    (including emoji, accented and CJK content) passes through
    byte-identical."""
    out: list[str] = []
    for ch in value:
        code = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif ch == "," and escape_comma:
            out.append("\\x2c")
        elif _field_needs_escape(ch):
            if code <= 0xFF:
                out.append(f"\\x{code:02x}")
            elif code <= 0xFFFF:
                out.append(f"\\u{code:04x}")
            else:
                out.append(f"\\U{code:08x}")
        else:
            out.append(ch)
    return "".join(out)


def _escape_record_id(record_id: str) -> str:
    """Neutralise a model-supplied record id inside a ``|``-delimited
    note line — see ``_escape_field`` for the contract."""
    return _escape_field(record_id)


def _note_line(note: StateNote) -> str:
    return "|".join((
        _escape_record_id(note.record_id), _escape_field(note.kind),
        _escape_field(note.status),
        f"r{note.revision}", _escape_field(note.summary),
        ",".join(
            _escape_field(r, escape_comma=True) for r in note.evidence_refs
        ),
        note.authority))


def _snippet_text(snippet: EvidenceSnippet) -> str:
    ref = snippet.ref
    # Every header field is escaped defensively (evidence_digest included:
    # a newline there would otherwise split the header) and the body is
    # escaped too, so hostile content can never forge sibling evidence:/
    # minimal: lines inside the rendered snippet.
    lines = [
        f"evidence:{_escape_field(ref.ref_id)}|{_escape_field(ref.cls)}"
        f"|{_escape_field(ref.authority)}"
        f"|{_escape_field(ref.evidence_digest)}"
        f"|{_escape_field(str(ref.span_start))}-"
        f"{_escape_field(str(ref.span_end))}",
        _escape_field(snippet.text),
    ]
    if snippet.minimal_value is not None:
        # the minimal value is a single-line field: control/format
        # characters and line breaks escape rather than inject extra
        # fake headers or content lines into the projection.
        lines.append(f"minimal:{_escape_field(snippet.minimal_value)}")
    return "\n".join(lines)


def _snippet_message(snippet: EvidenceSnippet) -> _envelope.Message:
    """Render an evidence snippet at NO higher role than its declared
    authority — evidence is NEVER elevated to system. Standalone snippets
    have no provider tool pairing; content below ``user`` authority
    declines (see ``_authority_render``) rather than riding the ``user``
    role the wire cannot distinguish from real user input."""
    authority = snippet.ref.authority
    role, provenance = _authority_render(authority)
    return _MESSAGE(role=role, parts=(_PART.text_part(
        _snippet_text(snippet), provenance=provenance,
        authority=authority),))


def _note_message(note: StateNote) -> _envelope.Message:
    role, provenance = _authority_render(note.authority)
    return _MESSAGE(role=role, parts=(_PART.text_part(
        _note_line(note), provenance=provenance,
        authority=note.authority),))


def _message_doc(message: _envelope.Message) -> dict[str, Any]:
    """Canonical serialisable form — opaque parts contribute their digest
    handle and provider, never the blob."""
    return {
        "role": message.role,
        "parts": [
            {
                "kind": p.kind,
                "text": p.text,
                "provenance": p.provenance,
                "authority": p.authority,
                "media_type": p.media_type,
                "call_id": p.call_id,
                "digest": p.digest,
                "opaque_digest": p.opaque.digest if p.opaque is not None else None,
                "opaque_provider": (
                    p.opaque.provider if p.opaque is not None else None),
            }
            for p in message.parts
        ],
    }


def _section_digest(messages: tuple[_envelope.Message, ...]) -> str:
    return sha256_canonical([_message_doc(m) for m in messages])


def _wire_representable(message: _envelope.Message, provider: str) -> bool:
    """Whether ``message`` has an honest provider-wire form.

    A ``tool`` turn exists to carry call results; standalone text parked
    under the tool role has no provider pairing to ride and every wire
    mapper declines it. Chat Completions' strictest form is exactly one
    ``tool_result`` part and nothing else; OpenAI Responses instead emits
    one ``function_call_output`` item per result part, so parallel
    results grouped in a single tool turn ARE its native wire shape.
    Every other provider keeps the strictest rule. Such content stays in
    session history and state — the projection omits it rather than
    fabricate a call.
    """
    if message.role != "tool":
        return True
    if provider == "openai-responses":
        return bool(message.parts) and all(
            part.kind == "tool_result" for part in message.parts)
    return (len(message.parts) == 1
            and message.parts[0].kind == "tool_result")


def _validated_history(
    recent_turns: _envelope.Envelope, target: RenderTarget
) -> tuple[_envelope.Message, ...]:
    """Pairing + provider checks — the history window is never mutated,
    only validated. Orphan results or duplicate call ids are corruption:
    rendering them would teach a history that never happened."""
    report = _pairing.pair(recent_turns)
    if report.results_without_call or report.duplicate_call_ids or report.malformed_parts:
        raise ValueError(
            "tool_call/tool_result pairing violated: "
            f"{len(report.results_without_call)} orphan result(s), "
            f"{len(report.duplicate_call_ids)} duplicate call id(s), "
            f"{len(report.malformed_parts)} malformed part(s)")
    for message in recent_turns.messages:
        for part in message.parts:
            if part.kind == "reasoning_opaque" and part.opaque is not None:
                # the single transfer checkpoint: same provider or decline
                part.opaque.for_provider(target.provider)
    filtered = tuple(
        m for m in recent_turns.messages
        if _wire_representable(m, target.provider))
    if len(filtered) != len(recent_turns.messages):
        # Omitting a message must never strand a paired call: re-check
        # pairing on what actually renders and decline rather than emit
        # an exchange whose results silently never arrived.
        after = _pairing.pair(_envelope.Envelope(
            messages=filtered, provider=recent_turns.provider))
        answered = {call.call_id for call, _ in report.pairs}
        still_open = {ref.call_id for ref in after.calls_without_result}
        if (still_open & answered
                or after.results_without_call
                or after.duplicate_call_ids):
            raise ValueError(
                "projection cannot represent a paired tool result — "
                "decline rather than emit an abandoned call")
    return filtered


def render(
    checkpoint: Checkpoint,
    evidence_view: EvidenceView,
    recent_turns: _envelope.Envelope,
    target: RenderTarget,
    *,
    system_prompt: str = "",
    tool_schemas: tuple[str, ...] = (),
) -> Projection:
    """Render the three-section projection for ``target``.

    ``checkpoint`` supplies identity (``checkpoint_id``, ``branch``) and the
    fallback ``consolidated_revision``; ``target.consolidated_revision``
    overrides it when the planner names the consolidation point.
    """
    prefix_inputs = PrefixInputs(
        system_prompt=system_prompt, tool_schemas=tool_schemas,
        chat_template_id=target.chat_template_id,
        tokenizer_id=target.tokenizer_id)

    stable: list[_envelope.Message] = []
    if system_prompt:
        stable.append(_system_text(system_prompt))
    if tool_schemas:
        stable.append(_MESSAGE(
            role="system",
            parts=tuple(_PART.text_part(
                schema, provenance="host_injected", authority="system")
                for schema in tool_schemas)))
    for item in evidence_view.pinned:
        # byte-exact protected content, caller order preserved.  The role
        # never exceeds the declared authority: pins at system/developer
        # authority keep their honest roles, and pins at sub-user
        # authority (imported tool/observation content) DECLINE rather
        # than ride the ``user`` role — the wire cannot tell them apart
        # from real user input, so rendering them there would launder
        # untrusted bytes into user authority.
        role, provenance = _authority_render(item.authority)
        stable.append(_MESSAGE(
            role=role,
            parts=(_PART.text_part(
                item.text, provenance=provenance,
                authority=item.authority),)))
    if evidence_view.active_snapshot:
        grouped: dict[str, list[str]] = {}
        for n in evidence_view.active_snapshot:
            grouped.setdefault(n.authority, []).append(_note_line(n))
        for authority in sorted(
                grouped, key=lambda a: int(Authority.parse(a))):
            role, provenance = _authority_render(authority)
            stable.append(_MESSAGE(
                role=role,
                parts=(_PART.text_part(
                    "\n".join(sorted(grouped[authority])),
                    provenance=provenance, authority=authority),)))
    stable_tuple = tuple(stable)

    history_list = list(_validated_history(recent_turns, target))
    omitted = tuple(
        sha256_text(m.text) for m in recent_turns.messages
        if not _wire_representable(m, target.provider))
    history_list.extend(
        _snippet_message(s) for s in evidence_view.snippets)
    history_tuple = tuple(history_list)

    sparse_tuple = tuple(
        _note_message(n) for n in evidence_view.sparse_notes)

    messages = stable_tuple + history_tuple + sparse_tuple
    bounds = (
        ("stable_prefix", 0, len(stable_tuple)),
        ("history_window", len(stable_tuple),
         len(stable_tuple) + len(history_tuple)),
        ("sparse_state_notes", len(stable_tuple) + len(history_tuple),
         len(messages)),
    )

    # char offsets into the concatenated message text stream (text parts)
    char_cursor = 0
    char_starts: list[int] = []
    for m in messages:
        char_starts.append(char_cursor)
        char_cursor += len(m.text)
    layout_map: list[LayoutSection] = []
    for name, start_m, end_m in bounds:
        start_char = char_starts[start_m] if start_m < len(messages) else char_cursor
        end_char = (char_starts[end_m] if end_m < len(messages)
                    else char_cursor)
        layout_map.append(LayoutSection(
            name=name, start_message=start_m, end_message=end_m,
            start_char=start_char, end_char=end_char,
            digest=_section_digest(messages[start_m:end_m])))

    digest = sha256_canonical({
        "prefix_inputs": prefix_inputs.digest(),
        "messages": [_message_doc(m) for m in messages],
    })
    consolidated = (target.consolidated_revision
                    if target.consolidated_revision is not None
                    else checkpoint.created_seq)
    return Projection(
        messages=messages, digest=digest, layout_map=tuple(layout_map),
        prefix_inputs=prefix_inputs, target=target,
        checkpoint_id=checkpoint.checkpoint_id, branch=checkpoint.branch,
        consolidated_revision=consolidated, omitted=omitted)
