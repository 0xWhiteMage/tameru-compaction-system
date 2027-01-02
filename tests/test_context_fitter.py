"""``FitSession``: try a method, check it, try the next, and learn when the model asks again."""
from __future__ import annotations

from dataclasses import replace

import pytest

from tameru.compress_context import compress_context
from tameru.runtime.fitter import FitPolicy, FitSession, ToolResult, result_density

PROSE = "\n".join(f"Paragraph {i} explains how the billing module treats case {i * 7919 % 9973} and why." for i in range(300))
LOG = "\n".join(f"2026-04-01T00:{i // 60 % 60:02d}:{i % 60:02d}Z INFO worker tick #{i}" for i in range(400))
ERROR = "2026-04-01T09:00:00Z ERROR db_pool.py:142 ConnectionRefusedError: host=db-7"
POLICY = FitPolicy()


def row(key: str, text: str = PROSE, age: int = 5, **kw) -> ToolResult:
    return ToolResult(key=key, text=text, ref=f"ref-{key}", tool=kw.pop("tool", "read_file"), call=kw.pop("call", key), age=age, **kw)


def whole(session: FitSession, *rows: ToolResult) -> int:
    return sum(session._count(r.text) for r in rows)


def test_nothing_changes_while_there_is_room():
    session = FitSession()
    fit = session.fit([500, row("a")], 1_000_000)
    assert (fit.reason, fit.changes, session.shown) == ("room", {}, {})


def test_a_method_that_fails_is_followed_by_the_next_and_the_reason_is_kept():
    session, a, b = FitSession(), row("a"), row("b", PROSE + "\nend")
    fit = session.fit([500, a, b], whole(FitSession(), a, b))
    assert fit.reason == "fitted" and fit.after <= fit.target < fit.before
    assert {made.level for made in fit.changes.values()} <= {"brief", "pointer"}
    assert fit.refused["extract:fail_open"] == 2      # plain prose: nothing the extract may drop


def test_going_deeper_happens_only_until_the_target_is_met_and_oldest_first():
    rows = [row(k, PROSE + f"\n{k}") for k in "abcdef"]
    session = FitSession(replace(POLICY, retain=0.02))
    fit = session.fit([100, *rows], whole(FitSession(), *rows))
    levels = [fit.changes[k].level if k in fit.changes else "whole" for k in "abcdef"]
    order = {"pointer": 0, "brief": 1, "extract": 2, "whole": 3}
    assert fit.after <= fit.target
    assert [order[x] for x in levels] == sorted(order[x] for x in levels)


def test_every_distinct_error_survives_each_method():
    noisy = LOG + "\n" + ERROR + "\n" + LOG
    for level in ("extract", "brief", "pointer"):
        made = FitSession()
        a = row("a", noisy)
        made._sizes = {"a": made._count(noisy)}
        shown = made._show(a, level)
        assert shown is None or "ConnectionRefusedError" in shown.text
        if level == "pointer":
            assert shown is not None and "ref-a" in shown.text


def test_unread_and_just_read_results_stay_whole():
    fresh, just_read, old = row("a", age=0), row("b", PROSE + "\nb", age=1), row("c", PROSE + "\nc", age=9)
    fit = FitSession().fit([100, old, just_read, fresh], int(whole(FitSession(), fresh, just_read, old) * 1.4))
    assert set(fit.changes) == {"c"}


def test_urgent_ignores_quiet_but_never_touches_an_unread_result():
    fresh, just_read = row("a", age=0), row("b", PROSE + "\nb", age=1)
    fit = FitSession().fit([100, just_read, fresh], whole(FitSession(), fresh, just_read))
    assert set(fit.changes) == {"b"}


def test_asking_again_for_the_same_answer_cuts_that_tool_less():
    session, a = FitSession(), row("a", call="read x")
    filler = 100
    session.fit([filler, a], whole(FitSession(), a) * 2)
    assert session.shown["a"].level != "extract"
    session.fit([filler, a, row("a2", age=0, call="read x")], 1_000_000)
    assert session._strikes == {"read_file": 1}
    c = row("c", PROSE + "\nc", call="read y")
    fit = session.fit([filler, c], whole(FitSession(), c) * 2)
    assert {made.level for made in fit.changes.values()} <= {"extract", "brief"}
    other = row("d", PROSE + "\nd", tool="terminal", call="run z")
    assert FitPolicy().calm > 1
    fit = session.fit([filler, other], int(whole(FitSession(), other) * 1.3))
    assert "d" not in session.shown or session.shown["d"].level in ("brief", "pointer")


def test_a_rerun_with_a_new_answer_is_progress_not_regret():
    session, a = FitSession(), row("a", call="pytest", tool="terminal")
    session.fit([100, a], whole(FitSession(), a) * 2)
    session.fit([100, a, row("b", LOG, age=0, call="pytest", tool="terminal")], 1_000_000)
    assert session._strikes == {}


def test_strikes_fade_after_calm_answers():
    session = FitSession(replace(POLICY, calm=2))
    session.note_read_back("read_file")
    for _ in range(2):
        session.fit([10], 1_000)
    assert session._strikes == {}


def test_an_older_answer_to_the_same_call_becomes_a_pointer_first():
    old, new = row("a", call="status"), row("b", PROSE + "\nnow", call="status")
    fit = FitSession(replace(POLICY, retain=0.5)).fit([10, old, new], int(whole(FitSession(), old, new) * 1.5))
    assert fit.changes["a"].superseded and fit.changes["a"].level == "pointer" and "b" not in fit.changes


def test_a_change_that_does_not_repay_the_cache_is_dropped_unless_the_cache_is_cold():
    a = row("a")
    size = whole(FitSession(), a)
    parts, window, lean = [10, a, size * 20, row("z", "short", age=1)], size * 60, replace(POLICY, retain=0.001)
    warm = FitSession(lean).fit(parts, window)
    assert (warm.reason, warm.changes, warm.after) == ("not_worth_it", {}, warm.before)
    assert FitSession(lean).fit(parts, window, cold=True).changes


def test_the_same_pass_is_not_retried_until_the_context_grew():
    session, a = FitSession(replace(POLICY, retain=0.001)), row("a")
    size = whole(FitSession(), a)
    parts = [10, a, size * 20, row("z", "short", age=1)]
    assert session.fit(parts, size * 60).reason == "not_worth_it"
    assert session.fit(parts, size * 60).reason == "waiting"


def test_a_fit_never_reports_success_above_the_window():
    older, other = row("a", PROSE + "\na"), row("b", PROSE + "\nb")
    fit = FitSession().fit([9700, older, other], 10_000)
    assert fit.reason == "fitted" and fit.target <= 10_000 and fit.after <= 10_000
    assert fit.changes["b"].level == "pointer"


def test_reaching_the_target_without_repaying_the_cache_still_tries_shorter_methods():
    old, small = row("a"), row("z", "short", age=1)
    fit = FitSession().fit([old, 12_000, small], 52_000)
    assert fit.reason == "fitted" and fit.changes["a"].level == "pointer"


def test_an_unread_result_does_not_start_the_growth_cooldown():
    session = FitSession()
    assert session.fit([100, row("a", age=0)], 7_200).reason == "nothing_to_shorten"
    fit = session.fit([100, row("a", age=2)], 7_200)
    assert fit.reason == "fitted" and "a" in fit.changes


def test_shown_text_is_stable_between_passes():
    session, a = FitSession(), row("a")
    window = whole(FitSession(), a) * 2
    first = session.fit([100, a], window).changes["a"].text
    session.fit([100, a], window)
    assert session.shown["a"].text == first


def test_the_providers_count_corrects_a_low_estimate():
    session, a = FitSession(), row("a")
    window = whole(FitSession(), a) * 5
    assert session.fit([10, a], window).reason == "room"
    session.note_usage(10_000, 25_000)
    assert session.fit([10, a], window).changes


def test_a_host_compaction_makes_the_next_pass_start_earlier_within_bounds():
    session = FitSession()
    for _ in range(50):
        session.note_host_compaction()
    assert session._activation == pytest.approx(POLICY.target + 0.05)


def test_results_the_host_dropped_are_forgotten():
    session, a = FitSession(), row("a")
    session.fit([100, a], whole(FitSession(), a) * 2)
    session.fit([100], 1_000_000)
    assert not session.shown and not session._tried and not session._sizes


@pytest.mark.parametrize("bad", [dict(target=0.5), dict(activation=0.9), dict(quiet=0), dict(min_saving=1.0), dict(payback=-1.0)])
def test_policy_rejects_nonsense(bad):
    with pytest.raises(ValueError):
        FitPolicy(**bad)


def test_bad_inputs_are_refused():
    with pytest.raises(ValueError):
        FitSession().fit([row("a"), row("a")], 100)
    with pytest.raises(ValueError):
        FitSession().fit([], 0)


def test_adaptive_empty_floor_fails_open_instead_of_dropping_all_hits():
    dense_lines = [f"entry {i:03d}: billing metric val={i*7} tag=D-{i:03d}" for i in range(60)]
    dense_lines += [f"note {i:03d}: background detail code=B-{i:03d} memo text alpha beta gamma" for i in range(60)]
    dense_doc = "\n\n".join(dense_lines)
    res = compress_context(dense_doc, "billing", budget_ratio=0.5, mode="adaptive", ccr=False, citations=False)
    assert res.fail_open
    assert res.compressed_text == dense_doc


def test_density_weighted_allocation_sheds_repetitive_before_dense_and_scales_budget():
    rep = row("rep", LOG, age=5, tool="terminal")
    dense_text = "\n".join(f"record {i:03d}: metric={i*13} code=ALPHA-{i:03d} note=unique_{i*17}" for i in range(80))
    dense_text += "\n" + ERROR
    dense = row("dense", dense_text, age=9, tool="terminal", query="ALPHA code metric")
    assert result_density(rep.text) < result_density(dense.text, error_count=1)
    # Even though dense is older (age=9 > age=5), density_weighted shortens repetitive log first;
    # with retain=0.20, shedding rep alone hits target so dense stays whole.
    weighted = FitSession(replace(POLICY, density_weighted=True, retain=0.20))
    fit_w = weighted.fit([100, dense, rep], int(whole(weighted, dense, rep) * 1.4))
    assert set(fit_w.changes) == {"rep"}
    # Under default policy (oldest first), dense is shortened first instead.
    default = FitSession(replace(POLICY, density_weighted=False, retain=0.20))
    fit_d = default.fit([100, dense, rep], int(whole(default, dense, rep) * 1.4))
    assert "dense" in fit_d.changes
    # Dropping rows also prunes cached densities.
    weighted.fit([100], 1_000_000)
    assert not weighted._densities


def test_result_density_separates_counter_logs_from_diverse_templates():
    diverse = "\n".join(f"section_{chr(65 + i % 26)} field_{i % 13} action_{chr(97 + (i * 3) % 26)}" for i in range(40))
    assert result_density(LOG) < 0.25 < result_density(diverse)


def test_density_weighted_extract_does_not_force_error_row_compression():
    def _mk_code(n: int) -> str:
        out = []
        for i in range(n):
            out += [f"def compute_{i}(ctx, val={i}):", f"    return val + ctx.get('k_{i}', {i * 3})", ""]
        return "\n".join(f"{ln}|{text}" for ln, text in enumerate(out, 1))

    code = row("c1", _mk_code(120), age=10, tool="read_file", query="compute_88")
    l1 = row("l1", "\n".join(f"INFO cron tick #{i} ok" for i in range(400)), age=6, tool="terminal", query="status")
    l2 = row("l2", "\n".join(f"INFO sync tick #{i} ok" for i in range(350)), age=4, tool="terminal", query="status")
    err_lines = [f"INFO checkout req id={i} ok" for i in range(220)]
    err_lines[80] = "ERROR checkout gateway=DB-PAY-17 status=504 timeout=3000ms"
    err_lines[160] = "FATAL reservation stock_leak sku=SKU-441 remaining=-1"
    err = row("e1", "\n".join(err_lines), age=2, tool="terminal", query="stock_leak SKU-441")
    fs = FitSession(FitPolicy(density_weighted=True))
    total = sum(fs._count(r.text) for r in (code, l1, l2, err))
    fit = fs.fit([100, code, l1, l2, err], int(total * 2.0))
    assert "e1" not in fit.changes


def test_default_tokenizer_is_estimate_v2_while_core_default_stays_v1():
    from tameru.core.tokenizer import DEFAULT_TOKENIZER, ESTIMATE_V1, ESTIMATE_V2

    assert DEFAULT_TOKENIZER.source == ESTIMATE_V1
    assert FitSession()._tokenizer.source == ESTIMATE_V2


def test_telegraphic_headers_opt_in_and_preserves_custom_recover():
    sample = row("a", LOG, tool="terminal", label="tail app.log")
    verbose = FitSession()._head(sample, "pointer")
    assert "Before relying on what is missing" in verbose
    assert "ref-a" in verbose
    compact = FitSession(FitPolicy(telegraphic_headers=True))._head(sample, "pointer")
    assert compact == f"[tameru:pointer tail app.log 400L {len(LOG)}c recall/restore ref-a]\n"
    assert len(compact) < len(verbose)
    custom = FitSession(FitPolicy(telegraphic_headers=True), recover="fetch {ref}")._head(sample, "extract")
    assert custom == f"[tameru:extract tail app.log 400L {len(LOG)}c fetch ref-a]\n"


def test_admit_disabled_by_default_and_validates_bounds():
    sample = row("a", LOG, tool="terminal", label="tail app.log")
    assert FitSession().admit(sample) is None
    for bad in (
        {"admit_ratio": 0.0},
        {"admit_ratio": 1.0},
        {"admit_ratio": True},
        {"admit_max_chars": 0},
        {"admit_max_chars": False},
    ):
        with pytest.raises(ValueError):
            FitPolicy(**bad)


def test_admit_reduces_once_preserves_errors_and_steps_down_on_overflow():
    lines = [f"INFO req id={i} service=api status=200 ok" for i in range(260)]
    lines[120] = "ERROR gateway=DB-PAY-99 status=504 timeout=3000ms"
    noisy = "\n".join(lines)
    sample = row("r1", noisy, age=0, tool="terminal", label="api.log", query="timeout DB-PAY-99")
    sess = FitSession(FitPolicy(admit_ratio=0.25, telegraphic_headers=True))
    shown = sess.admit(sample)
    assert shown is not None and shown.level == "extract"
    assert "DB-PAY-99" in shown.text and "ref-r1" in shown.text
    assert shown.tokens < sess._count(noisy)
    # Idempotent: calling admit again returns the exact same Shown object.
    assert sess.admit(sample) is shown
    # Below window activation, fit() leaves the admitted text completely untouched (0 breaks).
    fit_room = sess.fit([100, sample], 100_000)
    assert fit_room.reason == "room" and not fit_room.changes
    assert sess.shown["r1"] is shown
    # Under urgent pressure, fit() steps down from extract -> brief/pointer without losing error.
    aged = replace(sample, age=5)
    fit_press = sess.fit([100, aged], max(120, shown.tokens))
    assert "r1" in fit_press.changes
    assert fit_press.changes["r1"].level in ("brief", "pointer")
    assert "DB-PAY-99" in fit_press.changes["r1"].text


def test_admit_max_chars_caps_large_result_with_brief_and_fails_open_on_small():
    tiny = row("s", "short output", tool="terminal")
    sess = FitSession(FitPolicy(admit_ratio=0.25, admit_max_chars=1200))
    assert sess.admit(tiny) is None
    big_text = "\n".join(f"record {i:04d}: alpha_{i*7} beta_{i*13} gamma_{i*19} payload" for i in range(400))
    big = row("b", big_text, tool="terminal", label="dump.txt", query="record payload")
    shown = sess.admit(big)
    assert shown is not None and shown.level == "brief"
    assert len(shown.text) < 1600


def test_admit_repeated_call_records_read_back_strike():
    lines = [f"INFO req id={i} service=api status=200 ok" for i in range(260)]
    lines[120] = "ERROR gateway=DB-PAY-99 status=504 timeout=3000ms"
    noisy = "\n".join(lines)
    r1 = row("r1", noisy, age=0, tool="terminal", call="cat api.log", query="timeout DB-PAY-99")
    r2 = row("r2", noisy, age=0, tool="terminal", call="cat api.log", query="timeout DB-PAY-99")
    sess = FitSession(FitPolicy(admit_ratio=0.25))
    assert sess.admit(r1) is not None
    sess.fit([100, r1], 100_000)
    assert sess._strikes.get("terminal", 0) == 0
    assert sess.admit(r2) is not None
    sess.fit([100, r1, r2], 100_000)
    assert sess._strikes.get("terminal", 0) == 1
    # Re-fitting the same rows does not double-count the strike.
    sess.fit([100, r1, r2], 100_000)
    assert sess._strikes.get("terminal", 0) == 1


# -- broadened _learn() read-back regret detection ------------------------------------------------------------


def test_regret_detects_rerun_with_volatile_timestamps_and_durations():
    base_lines = [
        f"2026-04-01T09:00:{i % 60:02d}Z FAILED tests/test_billing.py::test_case_{i} (1.20s)"
        for i in range(40)
    ]
    base_lines.append("40 failed, 12 passed in 4.82s")
    first = "\n".join(base_lines)
    rerun_lines = [
        f"2026-04-01T09:07:{(i + 3) % 60:02d}Z FAILED tests/test_billing.py::test_case_{i} (1.45s)"
        for i in range(40)
    ]
    rerun_lines.append("40 failed, 12 passed in 5.19s")
    second = "\n".join(rerun_lines)

    session = FitSession()
    a = row("a", first, tool="terminal", call="pytest tests/test_billing.py")
    session.fit([100, a], whole(session, a) * 2)
    assert "a" in session.shown
    b = row("b", second, age=0, tool="terminal", call="pytest tests/test_billing.py")
    session.fit([100, a, b], 1_000_000)
    assert session._strikes == {"terminal": 1}


def test_regret_ignores_distinct_rerun_progress_after_fix():
    failed = "\n".join(
        f"2026-04-01T09:00:{i % 60:02d}Z FAILED tests/test_billing.py::test_case_{i} AssertionError"
        for i in range(40)
    ) + "\n40 failed, 0 passed in 4.82s"
    passed = "\n".join(
        f"2026-04-01T09:05:{i % 60:02d}Z PASSED tests/test_billing.py::test_case_{i} ok"
        for i in range(40)
    ) + "\n40 passed in 2.11s"

    session = FitSession()
    a = row("a", failed, tool="terminal", call="pytest tests/test_billing.py")
    session.fit([100, a], whole(session, a) * 2)
    assert "a" in session.shown
    b = row("b", passed, age=0, tool="terminal", call="pytest tests/test_billing.py")
    session.fit([100, a, b], 1_000_000)
    assert session._strikes == {}


def test_regret_detects_partial_slice_and_line_numbered_read_back():
    file_lines = [
        f"def handler_{i}(req): return process_invoice(req, rule={i * 17 % 997})"
        for i in range(180)
    ]
    full_file = "\n".join(file_lines)
    # Re-read a dropped middle slice with line-number prefixes and a different call string.
    numbered_slice = "\n".join(f"{ln}|{text}" for ln, text in enumerate(file_lines[70:95], start=71))

    session = FitSession()
    a = row("a", full_file, tool="read_file", call="read_file src/billing.py")
    session.fit([100, a], whole(session, a) * 2)
    assert "a" in session.shown
    b = row("b", numbered_slice, age=0, tool="read_file", call="read_file src/billing.py:71-95")
    session.fit([100, a, b], 1_000_000)
    assert session._strikes == {"read_file": 1}


def test_regret_cross_tool_read_back_strikes_original_shortened_tool():
    file_lines = [
        f"def handler_{i}(req): return process_invoice(req, rule={i * 17 % 997})"
        for i in range(180)
    ]
    full_file = "\n".join(file_lines)
    sed_slice = "\n".join(file_lines[80:105])

    session = FitSession()
    a = row("a", full_file, tool="read_file", call="read_file src/billing.py")
    session.fit([100, a], whole(session, a) * 2)
    assert "a" in session.shown
    b = row("b", sed_slice, age=0, tool="terminal", call="sed -n '81,105p' src/billing.py")
    session.fit([100, a, b], 1_000_000)
    assert session._strikes == {"read_file": 1}


def test_regret_detects_explicit_ref_recovery_without_prefix_false_positive():
    session = FitSession()
    a = row("a", PROSE, tool="read_file", call="read_file docs/spec.md")
    session.fit([100, a], whole(session, a) * 2)
    assert "a" in session.shown
    # Prefix-overlapping ref-ab must not match ref-a.
    unrelated = row("u", "unrelated short text", age=0, tool="context", call="context.restore ref_id=ref-ab")
    session.fit([100, a, unrelated], 1_000_000)
    assert session._strikes == {}
    # Exact delimited ref-a strikes the original shortened tool.
    restored = row("r", "short restored excerpt", age=0, tool="context", call="context.restore ref_id=ref-a")
    session.fit([100, a, unrelated, restored], 1_000_000)
    assert session._strikes == {"read_file": 1}


def test_regret_detects_single_line_substring_and_ignores_tiny_boilerplate():
    single_line = " ".join(f"token_{i:04d}=value_{i * 13 % 991}" for i in range(250))
    session = FitSession()
    a = row("a", single_line, tool="terminal", call="cat dump.json")
    session.fit([100, a], whole(session, a) * 2)
    assert "a" in session.shown
    # Tiny boilerplate (< 120 chars) must not strike.
    tiny = row("t", "token_0100=value_309", age=0, tool="terminal", call="grep token_0100")
    session.fit([100, a, tiny], 1_000_000)
    assert session._strikes == {}
    # Substantial dropped single-line slice strikes.
    chunk = " ".join(f"token_{i:04d}=value_{i * 13 % 991}" for i in range(100, 120))
    assert len(chunk) >= 120
    big = row("b", chunk, age=0, tool="terminal", call="jq .slice dump.json")
    session.fit([100, a, tiny, big], 1_000_000)
    assert session._strikes == {"terminal": 1}
    # Dropping rows prunes the regret line cache.
    session.fit([100], 1_000_000)
    assert not session._regret_lines


# -- FitSession wired into ContextSession ---------------------------------------------------------------------


def _make_context_session(*, budget_tokens: int = 2000, **kw):
    from support.auth import mint_auth
    from tameru.api import ContextSession, MemoryStore, PolicySnapshot
    from tameru.storage.port import STORAGE_RIGHTS

    auth = mint_auth("alice", STORAGE_RIGHTS, branch="main")
    policy = PolicySnapshot(strategy="extract", budget_tokens=budget_tokens, pin_count=0)
    return ContextSession(MemoryStore(), auth, policy, session_id="sess-fit", **kw)


def test_context_session_fitter_validation_and_property():
    with pytest.raises(ValueError, match="at most one"):
        _make_context_session(fit_policy=FitPolicy(), fitter=FitSession())
    plain = _make_context_session()
    assert plain.fitter is None
    with pytest.raises(RuntimeError, match="fitter is not configured"):
        plain.fit_tool_results([100, row("a")])


def test_context_session_step_fits_tool_results_and_recovery_records_regret():
    from tameru.api import Authority, IngestEvent, TrustedIngestMeta

    noisy = LOG + "\n" + ERROR + "\n" + LOG
    # Pick a budget tight enough that raw LOG + ERROR + LOG overflows unless fitted.
    session = _make_context_session(budget_tokens=2000, fit_policy=FitPolicy())
    assert session.fitter is not None

    ing = session.ingest(
        IngestEvent(
            event_id="tool-1",
            role="tool",
            text=noisy,
            tool="terminal",
            label="tail app.log",
            call="tail app.log",
            query="ConnectionRefusedError",
        ),
        TrustedIngestMeta(source_authority=Authority.OBSERVATION, branch="main"),
    )
    assert ing.committed and ing.blob_ref is not None
    blob_ref = ing.blob_ref

    # Two assistant answers age the tool result past quiet=1.
    for idx in (1, 2):
        res = session.ingest(
            IngestEvent(event_id=f"asst-{idx}", role="assistant", text=f"Reviewed step {idx}."),
            TrustedIngestMeta(source_authority=Authority.ASSISTANT, branch="main"),
        )
        assert res.committed

    decision = session.step(cache_state="cold")
    assert decision.projection is not None
    assert decision.fit is not None
    assert "tool-1" in decision.fit.changes
    assert decision.acted is True
    assert "fitter-act" in decision.receipt.reason_codes
    shown = session.fitter.shown["tool-1"]
    assert blob_ref in shown.text
    assert "ConnectionRefusedError" in shown.text
    assert len(shown.text) < len(noisy)
    env_tool = [m for m in session._envelope().messages if m.role == "tool"]
    assert env_tool and env_tool[0].parts[0].text == shown.text

    # Restoring the shortened ref returns the full original and records a read-back strike.
    restored = session.restore(blob_ref)
    assert not isinstance(restored, Exception) and isinstance(restored, tuple)
    assert restored[0].decode("utf-8") == noisy
    assert session.fitter._strikes == {"terminal": 1}

    # search_original and recall on the shortened ref also record read-back strikes.
    searched = session.search_original(blob_ref, "ConnectionRefusedError")
    assert not isinstance(searched, Exception) and searched.total_matches == 1
    assert session.fitter._strikes == {"terminal": 2}

    recalled = session.recall("ConnectionRefusedError")
    assert not isinstance(recalled, Exception) and recalled.hits
    assert session.fitter._strikes == {"terminal": 3}


def test_context_session_admit_reduces_at_ingest_while_preserving_l3_original():
    from tameru.api import Authority, IngestEvent, TrustedIngestMeta

    noisy = LOG + "\n" + ERROR + "\n" + LOG
    session = _make_context_session(
        budget_tokens=20_000,
        fit_policy=FitPolicy(admit_ratio=0.25, telegraphic_headers=True),
    )
    ing = session.ingest(
        IngestEvent(
            event_id="tool-admit",
            role="tool",
            text=noisy,
            tool="terminal",
            label="app.log",
            call="cat app.log",
            query="ConnectionRefusedError",
        ),
        TrustedIngestMeta(source_authority=Authority.OBSERVATION, branch="main"),
    )
    assert ing.committed and ing.blob_ref is not None
    assert "tool-admit" in session.fitter.shown
    shown = session.fitter.shown["tool-admit"]
    assert len(shown.text) < len(noisy)
    assert "ConnectionRefusedError" in shown.text
    env_tool = [m for m in session._envelope().messages if m.role == "tool"]
    assert env_tool and env_tool[0].parts[0].text == shown.text
    restored = session.restore(ing.blob_ref)
    assert isinstance(restored, tuple) and restored[0].decode("utf-8") == noisy


def test_context_session_fit_tool_results_binds_refs_for_restore_regret():
    from tameru.api import Authority, IngestEvent, TrustedIngestMeta

    session = _make_context_session(budget_tokens=20_000, fit_policy=FitPolicy())
    ing = session.ingest(
        IngestEvent(event_id="raw-1", role="tool", text=PROSE, tool="read_file"),
        TrustedIngestMeta(source_authority=Authority.OBSERVATION, branch="main"),
    )
    assert ing.committed and ing.blob_ref is not None
    tr = ToolResult(key="ext-1", text=PROSE, ref=ing.blob_ref, tool="read_file", call="read_file x.py", age=5)
    fit = session.fit_tool_results([100, tr], window=whole(session.fitter, tr) * 2)
    assert "ext-1" in fit.changes
    assert session.fitter._strikes == {}
    restored = session.restore(ing.blob_ref)
    assert isinstance(restored, tuple) and restored[0].decode("utf-8") == PROSE
    assert session.fitter._strikes == {"read_file": 1}


def test_context_session_update_tool_record_invalidates_stale_fitter_state_default_policy():
    from tameru.api import Authority, IngestEvent, TrustedIngestMeta

    old_text = LOG + "\n" + ERROR + "\n" + LOG
    new_text = "FRESH_UPDATED_OUTPUT: all 42 integration tests passed after patch"
    session = _make_context_session(budget_tokens=4_500, fit_policy=FitPolicy())

    ing = session.ingest(
        IngestEvent(
            event_id="tool-orig",
            record_id="rec-tool",
            role="tool",
            text=old_text,
            tool="terminal",
            label="pytest",
            call="pytest -q",
        ),
        TrustedIngestMeta(source_authority=Authority.OBSERVATION, branch="main"),
    )
    assert ing.committed and ing.blob_ref is not None
    old_ref = ing.blob_ref

    for idx in (1, 2):
        res = session.ingest(
            IngestEvent(event_id=f"asst-{idx}", role="assistant", text=f"Reviewed step {idx}."),
            TrustedIngestMeta(source_authority=Authority.ASSISTANT, branch="main"),
        )
        assert res.committed

    fit_step = session.step(cache_state="cold")
    assert fit_step.fit is not None and "rec-tool" in fit_step.fit.changes
    assert "rec-tool" in session.fitter.shown

    upd = session.ingest(
        IngestEvent(
            event_id="tool-upd",
            record_id="rec-tool",
            op="update",
            role="tool",
            text=new_text,
            tool="terminal",
            label="pytest",
            call="pytest -q",
        ),
        TrustedIngestMeta(source_authority=Authority.OBSERVATION, branch="main"),
    )
    assert upd.committed and upd.blob_ref is not None and upd.projection is not None
    new_ref = upd.blob_ref
    assert new_ref != old_ref
    assert "rec-tool" not in session.fitter.shown

    env_tool = [m for m in session._envelope().messages if m.role == "tool"]
    assert len(env_tool) == 1
    assert env_tool[0].parts[0].text == new_text
    assert "ConnectionRefusedError" not in env_tool[0].parts[0].text
    assert session._tool_results["rec-tool"].text == new_text

    # Later steps must also serve the new text rather than stale shortened output.
    after_step = session.step(cache_state="cold")
    assert after_step.projection is not None
    env_after = [m for m in session._envelope().messages if m.role == "tool"]
    assert len(env_after) == 1 and env_after[0].parts[0].text == new_text

    # Restoring the new ref returns the new exact original; restoring the old ref does not strike.
    restored_new = session.restore(new_ref)
    assert isinstance(restored_new, tuple) and restored_new[0].decode("utf-8") == new_text
    restored_old = session.restore(old_ref)
    assert isinstance(restored_old, tuple) and restored_old[0].decode("utf-8") == old_text
    assert session.fitter._strikes == {}


def test_context_session_update_tool_record_invalidates_stale_fitter_state_admit_ratio():
    from tameru.api import Authority, IngestEvent, TrustedIngestMeta

    old_text = LOG + "\n" + ERROR + "\n" + LOG
    new_error = "TimeoutError: replica-west failed health check after 30s"
    new_log = "\n".join(
        f"2026-04-12 10:{i // 60:02d}:{i % 60:02d} INFO replica-west heartbeat seq={i} latency_ms={12 + i % 7}"
        for i in range(180)
    )
    new_text = new_log + "\n" + new_error + "\n" + new_log
    session = _make_context_session(
        budget_tokens=20_000,
        fit_policy=FitPolicy(admit_ratio=0.25, telegraphic_headers=True),
    )

    ing = session.ingest(
        IngestEvent(
            event_id="admit-orig",
            record_id="rec-admit",
            role="tool",
            text=old_text,
            tool="terminal",
            label="app.log",
            call="cat app.log",
            query="ConnectionRefusedError",
        ),
        TrustedIngestMeta(source_authority=Authority.OBSERVATION, branch="main"),
    )
    assert ing.committed and ing.blob_ref is not None
    old_ref = ing.blob_ref
    assert "rec-admit" in session.fitter.shown
    assert "ConnectionRefusedError" in session.fitter.shown["rec-admit"].text

    upd = session.ingest(
        IngestEvent(
            event_id="admit-upd",
            record_id="rec-admit",
            op="update",
            role="tool",
            text=new_text,
            tool="terminal",
            label="replica.log",
            call="cat replica.log",
            query="TimeoutError",
        ),
        TrustedIngestMeta(source_authority=Authority.OBSERVATION, branch="main"),
    )
    assert upd.committed and upd.blob_ref is not None and upd.projection is not None
    new_ref = upd.blob_ref
    assert "rec-admit" in session.fitter.shown
    new_shown = session.fitter.shown["rec-admit"]
    assert "TimeoutError" in new_shown.text
    assert "ConnectionRefusedError" not in new_shown.text
    assert new_ref in new_shown.text

    env_tool = [m for m in session._envelope().messages if m.role == "tool"]
    assert len(env_tool) == 1
    assert env_tool[0].parts[0].text == new_shown.text
    assert session._tool_results["rec-admit"].text == new_text

    # Old ref no longer attributes regret to the updated record; new ref restores exact original and strikes.
    restored_old = session.restore(old_ref)
    assert isinstance(restored_old, tuple) and restored_old[0].decode("utf-8") == old_text
    assert session.fitter._strikes == {}

    restored_new = session.restore(new_ref)
    assert isinstance(restored_new, tuple) and restored_new[0].decode("utf-8") == new_text
    assert session.fitter._strikes == {"terminal": 1}


def test_context_session_retract_and_reopen_tool_record_clears_fitter_state():
    from tameru.api import Authority, IngestEvent, TrustedIngestMeta

    old_text = LOG + "\n" + ERROR + "\n" + LOG
    reopened_text = "REOPENED_CLEAN_STATUS: database pool recovered"
    session = _make_context_session(budget_tokens=4_500, fit_policy=FitPolicy())

    ing = session.ingest(
        IngestEvent(
            event_id="tool-open",
            record_id="rec-cycle",
            role="tool",
            text=old_text,
            tool="terminal",
            call="check-db",
        ),
        TrustedIngestMeta(source_authority=Authority.OBSERVATION, branch="main"),
    )
    assert ing.committed and ing.blob_ref is not None
    old_ref = ing.blob_ref

    for idx in (1, 2):
        session.ingest(
            IngestEvent(event_id=f"asst-c-{idx}", role="assistant", text=f"Step {idx}."),
            TrustedIngestMeta(source_authority=Authority.ASSISTANT, branch="main"),
        )
    fit_step = session.step(cache_state="cold")
    assert fit_step.fit is not None and "rec-cycle" in fit_step.fit.changes

    ret = session.ingest(
        IngestEvent(
            event_id="tool-ret",
            record_id="rec-cycle",
            op="retract",
            role="tool",
            text="superseded",
            tool="terminal",
        ),
        TrustedIngestMeta(source_authority=Authority.OBSERVATION, branch="main"),
    )
    assert ret.committed
    assert "rec-cycle" not in session.fitter.shown
    assert "rec-cycle" not in session._tool_results
    assert old_ref not in session._ref_tools

    reopen = session.ingest(
        IngestEvent(
            event_id="tool-reopen",
            record_id="rec-cycle",
            op="reopen",
            role="tool",
            text=reopened_text,
            tool="terminal",
        ),
        TrustedIngestMeta(source_authority=Authority.OBSERVATION, branch="main"),
    )
    assert reopen.committed and reopen.blob_ref is not None
    env_tool = [m for m in session._envelope().messages if m.role == "tool"]
    assert len(env_tool) == 1 and env_tool[0].parts[0].text == reopened_text
    restored = session.restore(reopen.blob_ref)
    assert isinstance(restored, tuple) and restored[0].decode("utf-8") == reopened_text


