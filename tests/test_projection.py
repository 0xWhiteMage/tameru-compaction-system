"""WP-P1-04 tests: projection render layout + conservative earliest-change diff.

Covers the fixed three-section layout (stable_prefix → history_window →
sparse_state_notes), byte-exact protected content, multimodal/pairing/
opaque-provider invariants, all four prefix-input invalidations, the
conservative-vs-exact diff contract, and the planner P0-06 re-baseline:
``projection.diff`` feeding ``reusable_prefix`` + ``select`` +
``transaction_cost`` turns the interim index-0 full invalidation into a
block-aligned reusable prefix.
"""
from __future__ import annotations

import pytest

from tameru.context_planner.v2.cache import reusable_prefix
from tameru.context_planner.v2.cost import CLOUD_CACHED, transaction_cost
from tameru.context_planner.v2.select import (
    CandidateAction,
    DecisionContext,
    select,
)
from tameru.evidence.references import EvidenceRef
from tameru.model.records import Checkpoint
from tameru.projection import (
    EvidenceSnippet,
    EvidenceView,
    PinnedItem,
    RenderTarget,
    StateNote,
    diff,
    render,
)
from tameru.transcript.envelope import Envelope, Message, OpaquePart, Part


# ----------------------------------------------------------------- helpers


def _target(**over: object) -> RenderTarget:
    base = dict(
        provider="prov-a", model="m1", chat_template_id="tpl-1",
        tokenizer_id="tok-1", cache_block_size=16,
        consolidated_revision=7)
    base.update(over)
    return RenderTarget(**base)  # type: ignore[arg-type]


def _checkpoint(seq: int = 1) -> Checkpoint:
    return Checkpoint(f"cp{seq}", "main", "ab" * 32, seq, 3)


def _env(*messages: Message, provider: str = "prov-a") -> Envelope:
    return Envelope(messages=tuple(messages), provider=provider)


def _user_msg(text: str) -> Message:
    return Message("user", (Part.text_part(
        text, provenance="user_authored", authority="user"),))


def _sys_prompt() -> str:
    return "You are a careful engineering assistant. " * 8


def _tokens(text: str) -> int:
    return max(1, len(text) // 4)


def _exact_diff(prev, new):
    return diff(
        prev, new, tokenizer_exact=True, tokenizer_ref="tok-1",
        verified_cache_blocks=True, count_tokens=_tokens)


def _note(rid: str, rev: int = 2, summary: str = "did work") -> StateNote:
    return StateNote(rid, "task", "active", summary, rev, ("ev-1",))


def _snippet() -> EvidenceSnippet:
    ref = EvidenceRef(
        ref_id="ref-1", evidence_digest="cd" * 32, cls="fact",
        span_start=0, span_end=12, authority="observation")
    return EvidenceSnippet(ref=ref, text="the file says X",
                           minimal_value="X")


# -------------------------------------------------------------------- layout


def test_layout_order_and_section_bounds() -> None:
    view = EvidenceView(
        pinned=(PinnedItem("p1", "pin me"),),
        active_snapshot=(_note("s1"),),
        sparse_notes=(_note("n1"), _note("n2")),
        snippets=(_snippet(),))
    env = _env(_user_msg("hello"), provider="prov-a")
    proj = render(_checkpoint(), view, env, _target(),
                  system_prompt=_sys_prompt(), tool_schemas=("s1", "s2"))

    names = [s.name for s in proj.layout_map]
    assert names == ["stable_prefix", "history_window",
                     "sparse_state_notes"]
    sp, hw, sn = proj.layout_map
    # contiguous, covering every message exactly once
    assert (sp.start_message, sp.end_message) == (0, sp.end_message)
    assert sp.end_message == hw.start_message
    assert hw.end_message == sn.start_message
    assert sn.end_message == len(proj.messages)
    # expected census: system + tools + pinned + snapshot = 4 stable;
    # history msg + snippet = 2; sparse = 2
    assert sp.end_message == 4
    assert hw.end_message == 6
    assert sn.end_message == 8
    for s in proj.layout_map:
        assert len(s.digest) == 64


def test_sparse_append_leaves_prefix_and_history_identical() -> None:
    env = _env(_user_msg("turn one"), _user_msg("turn two"))
    view_a = EvidenceView(
        pinned=(PinnedItem("p1", "keep me"),),
        active_snapshot=(_note("s1"),),
        sparse_notes=(_note("n1"),))
    view_b = EvidenceView(
        pinned=(PinnedItem("p1", "keep me"),),
        active_snapshot=(_note("s1"),),
        sparse_notes=(_note("n1"), _note("n2", summary="new note")))
    kwargs = dict(system_prompt=_sys_prompt(), tool_schemas=("s1",))
    pa = render(_checkpoint(1), view_a, env, _target(), **kwargs)
    pb = render(_checkpoint(2), view_b, env, _target(), **kwargs)

    assert pb.messages[:len(pa.messages)] == pa.messages
    assert pb.layout_map[0].digest == pa.layout_map[0].digest
    assert pb.layout_map[1].digest == pa.layout_map[1].digest
    assert pb.layout_map[2].digest != pa.layout_map[2].digest
    # only the sparse section grew
    assert pb.layout_map[2].end_message == pa.layout_map[2].end_message + 1


def test_pinned_content_is_byte_exact() -> None:
    tricky = "café 🧪  pin: never trim   \n  leading space kept  "
    view = EvidenceView(pinned=(
        PinnedItem("p1", tricky, authority="user_pin"),
        PinnedItem("p2", "  spaced   out  "),
    ))
    proj = render(_checkpoint(), view, _env(), _target())
    texts = [m.text for m in proj.messages]
    assert tricky in texts
    assert "  spaced   out  " in texts
    # caller order preserved, not sorted
    assert texts.index(tricky) < texts.index("  spaced   out  ")


def test_snapshot_lines_are_canonical_and_sorted() -> None:
    view = EvidenceView(active_snapshot=(
        _note("z9", summary="last"), _note("a1", summary="first")))
    proj = render(_checkpoint(), view, _env(), _target())
    snap = [m for m in proj.messages
            if "a1|task|active|r2|first|ev-1" in m.text]
    assert len(snap) == 1
    body = snap[0].text
    assert body.index("a1|") < body.index("z9|")


# ------------------------------------------------------- multimodal/pairing


def _paired_env() -> Envelope:
    call = Message("assistant", (Part(
        kind="tool_call", text='{"fn":"ls"}', provenance="model_generated",
        authority="assistant", call_id="c1"),))
    result = Message("tool", (Part(
        kind="tool_result", text="file.txt", provenance="tool_output",
        authority="tool", call_id="c1"),))
    return _env(call, result)


def test_tool_pairing_and_multimodal_passthrough() -> None:
    img = Part(kind="image", text=None, provenance="user_authored",
               authority="user", media_type="image/png", digest="ee" * 32)
    audio = Part(kind="audio", text=None, provenance="tool_output",
                 authority="tool", media_type="audio/wav",
                 digest="ff" * 32)
    ref = Part(kind="reference", text=None, provenance="user_authored",
               authority="user", media_type="text/plain",
               digest="aa" * 32)
    msg = Message("user", (Part.text_part("look", provenance="user_authored",
                                        authority="user"), img, audio, ref))
    env = _env(msg, *_paired_env().messages)
    proj = render(_checkpoint(), EvidenceView(), env, _target())
    history = proj.messages[proj.layout_map[1].start_message:
                            proj.layout_map[1].end_message]
    # parts pass through object-identical
    assert history[0].parts[1] is img
    assert history[0].parts[2] is audio
    assert history[0].parts[3] is ref
    # tool_call and tool_result both present, pairing intact
    kinds = [p.kind for m in history for p in m.parts]
    assert "tool_call" in kinds and "tool_result" in kinds


def test_orphan_tool_result_rejected() -> None:
    orphan = Message("tool", (Part(
        kind="tool_result", text="x", provenance="tool_output",
        authority="tool", call_id="ghost"),))
    with pytest.raises(ValueError, match="pairing"):
        render(_checkpoint(), EvidenceView(), _env(orphan), _target())


def test_duplicate_call_id_rejected() -> None:
    def call_msg() -> Message:
        return Message("assistant", (Part(
            kind="tool_call", text="{}", provenance="model_generated",
            authority="assistant", call_id="dup"),))
    with pytest.raises(ValueError, match="pairing"):
        render(_checkpoint(), EvidenceView(),
               _env(call_msg(), call_msg()), _target())


def test_reasoning_opaque_same_provider_passthrough() -> None:
    blob = b'{"signed":"reasoning-bytes"}'
    opaque = OpaquePart.capture(blob, provider="prov-a")
    part = Part(kind="reasoning_opaque", text=None,
                provenance="model_generated", authority="assistant",
                opaque=opaque)
    msg = Message("assistant", (part,))
    proj = render(_checkpoint(), EvidenceView(), _env(msg), _target())
    rendered = proj.messages[-1].parts[0]
    assert rendered.opaque is opaque
    assert rendered.opaque.blob == blob  # byte-exact


def test_reasoning_opaque_cross_provider_declines() -> None:
    opaque = OpaquePart.capture(b"signed", provider="prov-a")
    part = Part(kind="reasoning_opaque", text=None,
                provenance="model_generated", authority="assistant",
                opaque=opaque)
    msg = Message("assistant", (part,))
    with pytest.raises(ValueError, match="cannot be transferred"):
        render(_checkpoint(), EvidenceView(), _env(msg),
               _target(provider="prov-b"))


def test_snippet_preserves_authority_never_elevates() -> None:
    def _ref(rid: str, authority: str) -> EvidenceRef:
        return EvidenceRef(
            ref_id=rid, evidence_digest="cd" * 32, cls="fact",
            span_start=0, span_end=12, authority=authority)

    view = EvidenceView(snippets=(
        EvidenceSnippet(ref=_ref("ref-u", "observation_untrusted"),
                        text="untrusted observation"),
        EvidenceSnippet(ref=_ref("ref-t", "tool"), text="tool output"),
        EvidenceSnippet(ref=_ref("ref-s", "system"), text="sys note"),
    ))
    proj = render(_checkpoint(), view, _env(_user_msg("hi")), _target())
    snippet_msgs = [m for m in proj.messages if "evidence:ref-" in m.text]
    assert len(snippet_msgs) == 3
    by_ref = {
        m.text.split("|")[0].removeprefix("evidence:"): m
        for m in snippet_msgs}

    untrusted = by_ref["ref-u"]
    assert untrusted.role == "tool"
    assert untrusted.parts[0].authority == "observation_untrusted"
    assert untrusted.parts[0].provenance == "tool_output"

    tool_msg = by_ref["ref-t"]
    assert tool_msg.role == "tool"
    assert tool_msg.parts[0].authority == "tool"

    sys_msg = by_ref["ref-s"]
    assert sys_msg.role == "system"
    assert sys_msg.parts[0].authority == "system"

    # the regression: evidence must never be laundered into system authority
    for m in (untrusted, tool_msg):
        assert m.role != "system"
        assert m.parts[0].authority != "system"


# ---------------------------------------------------------------------- diff


def _base_projection(**render_kw: object):
    view = EvidenceView(
        pinned=(PinnedItem("p1", "pin"),),
        active_snapshot=(_note("s1"),),
        sparse_notes=(_note("n1"),))
    kwargs: dict[str, object] = {
        "system_prompt": _sys_prompt(), "tool_schemas": ("s1", "s2")}
    kwargs.update(render_kw)
    return render(_checkpoint(1), view, _env(_user_msg("turn")),
                  _target(), **kwargs)  # type: ignore[arg-type]


def test_diff_prefix_input_invalidations() -> None:
    base = _base_projection()
    cases = [
        ("system-prompt-changed",
         lambda: _base_projection(system_prompt="different prompt")),
        ("tool-schema-changed",
         lambda: _base_projection(tool_schemas=("s2", "s1"))),
        ("chat-template-changed",
         lambda: render(_checkpoint(1), EvidenceView(), _env(),
                        _target(chat_template_id="tpl-2"))),
        ("tokenizer-changed",
         lambda: render(_checkpoint(1), EvidenceView(), _env(),
                        _target(tokenizer_id="tok-2"))),
    ]
    for reason, make in cases:
        change = _exact_diff(base, make())
        assert change.index == 0, reason
        assert change.reason == reason, reason


def test_diff_conservative_degradation() -> None:
    view_a = EvidenceView(sparse_notes=(_note("n1"),))
    view_b = EvidenceView(sparse_notes=(_note("n1"), _note("n2")))
    env = _env(_user_msg("x" * 400))
    pa = render(_checkpoint(1), view_a, env, _target(),
                system_prompt=_sys_prompt())
    pb = render(_checkpoint(2), view_b, env, _target(),
                system_prompt=_sys_prompt())
    assert pa.digest != pb.digest
    for kwargs in (
        dict(tokenizer_exact=False, verified_cache_blocks=True,
             count_tokens=_tokens),
        dict(tokenizer_exact=True, verified_cache_blocks=False,
             count_tokens=_tokens),
        dict(tokenizer_exact=True, verified_cache_blocks=True,
             count_tokens=None),
        dict(),  # all defaults: nothing verified
    ):
        change = diff(pa, pb, tokenizer_ref="tok-1", **kwargs)
        assert change.index == 0
        assert change.exact is False
        assert change.reason == "conservative-unverified"


def test_diff_exact_block_aligned_on_sparse_append() -> None:
    view_a = EvidenceView(sparse_notes=(_note("n1"),))
    view_b = EvidenceView(sparse_notes=(_note("n1"), _note("n2")))
    env = _env(_user_msg("x" * 400))
    pa = render(_checkpoint(1), view_a, env, _target(),
                system_prompt=_sys_prompt())
    pb = render(_checkpoint(2), view_b, env, _target(),
                system_prompt=_sys_prompt())
    change = _exact_diff(pa, pb)
    assert change.exact is True
    assert change.reason == "block-aligned-change"
    assert change.index > 0
    assert change.index % 16 == 0  # floored to cache_block_size
    # index equals tokens of everything before the appended note,
    # floored — the whole prior projection is reusable
    total_prev = sum(_tokens(m.text) for m in pa.messages)
    assert change.index == (total_prev // 16) * 16


def test_diff_identical_projection() -> None:
    proj = _base_projection()
    same = _base_projection()
    assert proj.digest == same.digest
    change = _exact_diff(proj, same)
    assert change.reason == "identical"
    assert change.exact is True
    total = sum(_tokens(m.text) for m in proj.messages)
    assert change.index == (total // 16) * 16
    # unverified identical stays conservative
    cons = diff(proj, same)
    assert cons.reason == "unverified-cache-conservative"
    assert cons.index == 0


def test_diff_mid_history_change_index() -> None:
    env_a = _env(_user_msg("first " * 60), _user_msg("second " * 60),
                 _user_msg("third " * 60))
    env_b = _env(_user_msg("first " * 60), _user_msg("CHANGED " * 60),
                 _user_msg("third " * 60))
    view = EvidenceView(sparse_notes=(_note("n1"),))
    pa = render(_checkpoint(1), view, env_a, _target(),
                system_prompt=_sys_prompt())
    pb = render(_checkpoint(2), view, env_b, _target(),
                system_prompt=_sys_prompt())
    change = _exact_diff(pa, pb)
    assert change.reason == "block-aligned-change"
    # earliest change is inside history, well before the sparse tail
    sparse_start = pa.layout_map[2].start_message
    changed_msg = pa.layout_map[1].start_message + 1
    assert changed_msg < sparse_start
    prefix_tokens = sum(
        _tokens(m.text)
        for m in pa.messages[:changed_msg])
    assert change.index == (prefix_tokens // 16) * 16


# ------------------------------------------------------- planner re-baseline


def test_planner_rebaseline_before_vs_after() -> None:
    """WP-P0-06 interim index=0 vs WP-P1-04 projection.diff().

    Append-only sparse-note growth: BEFORE the projection diff existed the
    planner charged a full-prefix invalidation (earliest changed token 0 →
    zero eligible reuse, full suffix rebuild). AFTER, ``diff`` returns a
    block-aligned index inside the verified prefix → non-zero
    ``eligible_tokens``, a reduced ``suffix_charge_tokens`` and a lower
    ``transaction_cost``.
    """
    env = _env(
        _user_msg("please refactor the parser " * 12),
        _user_msg("and keep the tests green " * 12),
    )
    common = dict(system_prompt=_sys_prompt(), tool_schemas=("s1", "s2"))
    view_prev = EvidenceView(
        pinned=(PinnedItem("p1", "never drop this pin"),),
        active_snapshot=(_note("s1", summary="snapshot at rev 7"),),
        sparse_notes=(_note("n1"), _note("n2")))
    view_new = EvidenceView(
        pinned=(PinnedItem("p1", "never drop this pin"),),
        active_snapshot=(_note("s1", summary="snapshot at rev 7"),),
        sparse_notes=(_note("n1"), _note("n2"), _note("n3",
                                                       summary="late note")))
    prev = render(_checkpoint(1), view_prev, env, _target(), **common)
    new = render(_checkpoint(2), view_new, env, _target(), **common)
    assert prev.layout_map[0].digest == new.layout_map[0].digest
    assert prev.layout_map[1].digest == new.layout_map[1].digest

    total_tokens = sum(_tokens(m.text) for m in new.messages)
    ctx = DecisionContext(
        event_kind="optional", cache_state="partial", stock_state="enabled",
        total_tokens=total_tokens, block_size=16)
    utility = 5_000

    # ---------------- BEFORE: interim earliest-changed-token = 0 ----------
    before_change = diff(prev, new)  # no exactness claimed → index 0
    assert before_change.index == 0 and before_change.exact is False
    before_reuse = reusable_prefix(
        total_tokens=total_tokens, earliest_changed_token=0,
        cache_block_size=16, identity_matches=True)
    assert before_reuse.eligible_tokens == 0
    before_decision = select(
        (CandidateAction(position=0, kind="sparse-note-append",
                         utility_utok=utility),),
        ctx, CLOUD_CACHED, reused_tokens=before_reuse.eligible_tokens)
    assert before_decision.suffix_charge_tokens == total_tokens
    before_cost = transaction_cost(
        profile=CLOUD_CACHED, reused_tokens=before_reuse.eligible_tokens,
        reprocessed_tokens=before_decision.suffix_charge_tokens,
        suffix_rebuilt_tokens=before_decision.suffix_charge_tokens,
        cache_state=before_reuse.state)

    # ----------------- AFTER: projection.diff() exact + verified ----------
    after_change = _exact_diff(prev, new)
    assert after_change.exact is True
    assert after_change.reason == "block-aligned-change"
    assert after_change.index > 0
    after_reuse = reusable_prefix(
        total_tokens=total_tokens,
        earliest_changed_token=after_change.index,
        cache_block_size=16, identity_matches=True)
    assert after_reuse.eligible_tokens > 0
    assert after_reuse.eligible_tokens == after_change.index
    after_decision = select(
        (CandidateAction(position=after_change.index,
                         kind="sparse-note-append",
                         utility_utok=utility),),
        ctx, CLOUD_CACHED, reused_tokens=after_reuse.eligible_tokens)
    assert (after_decision.suffix_charge_tokens
            < before_decision.suffix_charge_tokens)
    after_cost = transaction_cost(
        profile=CLOUD_CACHED, reused_tokens=after_reuse.eligible_tokens,
        reprocessed_tokens=after_decision.suffix_charge_tokens,
        suffix_rebuilt_tokens=after_decision.suffix_charge_tokens,
        cache_state=after_reuse.state)

    # the recorded decision diff: same event, same utility — only the
    # earliest-change index moved, and the economics follow it
    assert after_cost < before_cost
    assert after_reuse.state in ("partial", "warm")
    assert before_reuse.state == "cold"
