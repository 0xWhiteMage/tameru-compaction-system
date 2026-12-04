"""Reassignment supersession: a later block assigning a distinctive key a
different value supersedes the earlier block — last definition wins."""
from tameru import supersession
from tameru.supersession import _assignments, _supersedes, apply_supersession


def _scored(*texts):
    return [{"text": t} for t in texts]


def test_same_key_new_value_supersedes():
    older = "connect_timeout_ms = 30000  # original"
    newer = "connect_timeout_ms = 5000  # current after INC-42"
    assert _supersedes(newer, older)


def test_same_key_same_value_is_repetition_not_supersession():
    older = "connect_timeout_ms = 5000"
    newer = "connect_timeout_ms = 5000"
    assert not _supersedes(newer, older)


def test_different_keys_do_not_supersede():
    older = "connect_timeout_ms = 30000"
    newer = "read_timeout_ms = 5000"
    assert not _supersedes(newer, older)


def test_short_generic_key_is_not_a_definition():
    # "note" and "result" are prose labels, not config keys.
    older = "note = first draft"
    newer = "note = second draft"
    assert not _supersedes(newer, older)
    older = "x = 1"
    newer = "x = 2"
    assert not _supersedes(newer, older)


def test_colon_form_needs_identifier_shape():
    older = "side_effects: none expected"
    newer = "side_effects: all callers updated"
    assert _supersedes(newer, older)
    # a plain prose label is not a definition
    older = "effects: none expected"
    newer = "effects: all callers updated"
    assert not _supersedes(newer, older)


def test_trailing_comment_ignored_in_value():
    older = "pool_size = 16"
    newer = "pool_size = 16  # unchanged since last week"
    assert not _supersedes(newer, older)
    newer = "pool_size = 32  # raised after INC-9"
    assert _supersedes(newer, older)


def test_assignments_last_wins_within_a_text():
    kv = _assignments("retry_limit = 3\nretry_limit = 5")
    assert kv["retry_limit|=|"] == "5"


def test_different_indent_is_a_different_setting():
    # nested YAML keys at different levels must not collide
    assert not _supersedes("    on_failure: always", "       on_failure: change")


def test_apply_supersession_drops_earlier_block():
    scored = _scored(
        "connect_timeout_ms = 30000",
        "unrelated line here",
        "connect_timeout_ms = 5000",
    )
    kept = apply_supersession(scored, {0, 1, 2})
    assert kept == {1, 2}


def test_apply_supersession_all_stale_values_dropped():
    scored = _scored(
        "retry_limit = 3",
        "retry_limit = 3",
        "retry_limit = 7",
    )
    kept = apply_supersession(scored, {0, 1, 2})
    assert kept == {2}


def test_apply_supersession_large_block_untouched():
    big_old = "retry_limit = 3\n" + "\n".join(f"alpha term{i}" for i in range(200))
    big_new = "retry_limit = 7\n" + "\n".join(f"beta term{i}" for i in range(200))
    scored = _scored(big_old, big_new)
    kept = apply_supersession(scored, {0, 1})
    assert kept == {0, 1}


def test_different_sections_same_key_not_superseded():
    # host: under [database] and host: under [cache] are different settings.
    older = "[database]\nhost = internal.db"
    newer = "[cache]\nhost = local.cache"
    assert not _supersedes(newer, older)


def test_different_yaml_parents_same_key_not_superseded():
    older = "database:\n  host: internal.db"
    newer = "cache:\n  host: local.cache"
    assert not _supersedes(newer, older)


def test_same_section_reassignment_still_supersedes():
    older = "[database]\nconnect_timeout_ms = 30000"
    newer = "[database]\nconnect_timeout_ms = 5000"
    assert _supersedes(newer, older)


def test_partial_update_keeps_earlier_block():
    # Only one of the earlier block's keys was reassigned: dropping the whole
    # block would lose unrelated settings.
    scored = _scored(
        "connect_timeout_ms = 30000\nretry_limit = 3",
        "connect_timeout_ms = 5000",
    )
    kept = apply_supersession(scored, {0, 1})
    assert 0 in kept and 1 in kept


def test_fully_superseded_block_still_drops():
    scored = _scored(
        "connect_timeout_ms = 30000",
        "connect_timeout_ms = 5000",
    )
    kept = apply_supersession(scored, {0, 1})
    assert kept == {1}




def test_indentless_lists_under_different_slash_key_paths_do_not_collide():
    older = (
        "services:\n"
        "  api/targets:\n"
        "  - name: alpha\n"
        "    timeout_ms: 100"
    )
    newer = (
        "services/api:\n"
        "  targets:\n"
        "  - name: beta\n"
        "    timeout_ms: 200"
    )
    assert not _supersedes(newer, older)


def test_literal_slash_key_no_collision():
    # "a/b = 1" is one setting, not key b under parent a.
    older = "a:\n  b_longkey = 1"
    newer = "a/b_longkey = 2"
    assert not _supersedes(newer, older)


def test_block_split_at_blank_line_still_supersedes():
    # The section header lives in the earlier block; the later block's
    # unscoped namesake still counts as the same setting.
    scored = _scored("[database]\nconnect_timeout_ms = 30000", "connect_timeout_ms = 5000")
    kept = apply_supersession(scored, {0, 1})
    assert kept == {1}


def test_split_header_namesake_scoped_by_document_order():
    # 'host_setting = c' stands after '[cache]' in the document — the
    # blank-line block split does not unscope it, so it redefines
    # cache.host_setting and leaves database.host_setting alone.
    scored = _scored(
        "[database]\nhost_setting = a",
        "[cache]\nhost_setting = b",
        "host_setting = c",
    )
    kept = apply_supersession(scored, {0, 1, 2})
    assert kept == {0, 2}


def test_truly_unscoped_namesake_kept():
    # A top-level 'host_setting' before any section header shares its bare
    # name with two different sections — still ambiguous, so nothing drops.
    scored = _scored(
        "host_setting = c",
        "[database]\nhost_setting = a",
        "[cache]\nhost_setting = b",
    )
    kept = apply_supersession(scored, {0, 1, 2})
    assert kept == {0, 1, 2}


def test_commented_and_padded_headers_normalize():
    older = "[ database ]\nconnect_timeout_ms = 30000"
    newer = "[database] ; prod\nconnect_timeout_ms = 5000"
    assert _supersedes(newer, older)


def test_yaml_parent_with_comment():
    kv = _assignments("database: # prod\n  connect_timeout_ms: 5000")
    assert "database\x1fconnect_timeout_ms|:|  " in kv


def test_stale_block_with_unrelated_notes_is_kept():
    # A block mixing a stale setting with a note must not lose the note:
    # whole-block deletion only applies to pure-assignment blocks.
    scored = [
        {"id": 0, "text": "timeout_ms = 30000\nremember to tune this"},
        {"id": 1, "text": "timeout_ms = 5000"},
    ]
    kept = apply_supersession(scored, {0, 1})
    assert 0 in kept


def test_pure_stale_assignment_block_still_drops():
    scored = [
        {"id": 0, "text": "timeout_ms = 30000\nretry_limit = 3"},
        {"id": 1, "text": "timeout_ms = 5000\nretry_limit = 9"},
    ]
    kept = apply_supersession(scored, {0, 1})
    assert kept == {1}


def test_toml_array_table_scopes_assignments():
    # [[servers]] is a TOML array-table header: keys under it scope to a
    # fresh 'servers\x1fk' per entry — siblings, never one table redefined.
    kv = _assignments("[alpha]\nhostname = a\n\n[[servers]]\nhostname = b\n")
    assert kv.get("servers\x1f1\x1fhostname|=|") == "b"
    assert "alpha\x1fhostname|=|" in kv


def test_toml_array_entries_do_not_supersede_each_other():
    # Two [[backends]] entries assign the same fields different values:
    # both are live array elements in TOML, not a redefinition.
    scored = _scored(
        "[[backends]]\nhostname = alpha\nretries = 3",
        "[[backends]]\nhostname = beta\nretries = 9",
    )
    kept = apply_supersession(scored, {0, 1})
    assert kept == {0, 1}


def test_generic_result_key_never_supersedes():
    # result = PASS / result = FAIL across two suites are independent
    # reports, not one setting being redefined.
    older = "result = PASS\nsuite = checkout\n"
    newer = "result = FAIL\nsuite = checkout\n"
    assert not _supersedes(newer, older)


def test_comment_only_value_is_not_an_assignment():
    kv = _assignments("timeout_ms = 5000\nsetting = ; just a note\n")
    assert "setting|=|" not in kv
    assert kv.get("timeout_ms|=|") == "5000"


def test_earlier_override_comment_cannot_veto_later_line():
    # A kept line standing EARLIER in the input that merely mentions
    # 'override' must never mark a later line stale.
    earlier = "docs say the timeout_ms setting can be overridden\n"
    later = "timeout_ms = 5000\n"
    assert not _supersedes(earlier, later, newer_is_later=False)


def test_oversized_bracket_line_is_not_a_header():
    line = "[" + "x" * 5000  # no closing bracket
    kv = _assignments(line + "\ntimeout_ms = 5000\n")
    assert kv.get("timeout_ms|=|") == "5000"


def test_toml_array_subtable_scoped_per_element():
    # ``[backends.tls]`` after ``[[backends]]`` attaches to that element —
    # a second entry's same-named subtable is its own table, not a
    # redefinition of the first's.
    older = "[[backends]]\nname = \"one\"\n[backends.tls]\nverify = false"
    newer = "[[backends]]\nname = \"two\"\n[backends.tls]\nverify = false"
    scope_of = supersession._document_scopes(older + "\n" + newer)
    assert not supersession._reassigns(
        newer, older,
        scopes=(scope_of[newer.split("\n")[-1]], scope_of[older.split("\n")[-1]]),
    )
    kv = supersession._assignments(older + "\n" + newer)
    assert "backends\x1f1\x1ftls\x1fverify|=|" in kv
    assert "backends\x1f2\x1ftls\x1fverify|=|" in kv


def test_fenced_config_example_not_supersession():
    # A ``` block's ``k = v`` is documentation: it never redefines the live
    # ``k = v`` and is never superseded by one.
    doc = "setting_key = 1\n```\nsetting_key = 2\n```"
    scope_of = supersession._document_scopes(doc)
    assert supersession._assignments_tracked(
        "setting_key = 2",
        supersession._scope_state(scope_of["setting_key = 2"]),
    ) == {}
    assert not supersession._reassigns(
        "setting_key = 2", "setting_key = 1",
        scopes=(scope_of["setting_key = 2"], scope_of["setting_key = 1"]),
    )


def test_dropped_header_reemitted_on_surviving_block():
    # The whole '[database]\nctm = 30000' block is stale once 'ctm = 5000'
    # supersedes it — it still drops, but the '[database]' header the kept
    # line depends on is re-emitted at the top of its block.
    scored = _scored(
        "Intro note about the system setup here.",
        "[database]\nconnect_timeout_ms = 30000",
        "Another unrelated note about the system.",
        "connect_timeout_ms = 5000",
    )
    kept = apply_supersession(scored, {0, 1, 2, 3})
    assert kept == {0, 2, 3}
    # The header re-emits on the first kept block that needed it — scope
    # flows forward from there, so the surviving value stays identified.
    assert scored[2]["text"].startswith("[database]\n")


def test_restore_reemits_section_header():
    from tameru import compress_context as cc
    scope_of = supersession._document_scopes(
        "[database]\nconnect_timeout_ms = 30000\n"
        "[cache]\nttl_seconds = 60"
    )
    after = "[cache]\nttl_seconds = 60"
    out = cc._append_scoped(
        after,
        ["connect_timeout_ms = 30000"],
        scope_of,
        supersession._document_headers(
            "[database]\nconnect_timeout_ms = 30000\n[cache]\nttl_seconds = 60"
        ),
    )
    assert out == "[cache]\nttl_seconds = 60\n[database]\nconnect_timeout_ms = 30000"


def test_restored_fenced_line_goes_back_in_a_fence():
    from tameru import compress_context as cc
    doc = "```\nsetting_key = 2\n```\n\n[cache]\nttl_seconds = 60"
    scope_of = supersession._document_scopes(doc)
    out = cc._append_scoped(
        "[cache]\nttl_seconds = 60",
        ["setting_key = 2"],
        scope_of,
        supersession._document_headers(doc),
    )
    assert out.endswith("\n```\nsetting_key = 2\n```")


def test_restored_array_field_is_not_restored():
    from tameru import compress_context as cc
    doc = "[[backends]]\nname = \"one\"\nverify = false\n[[backends]]\nname = \"two\""
    scope_of = supersession._document_scopes(doc)
    out = cc._append_scoped(
        "name = \"two\"",
        ["verify = false"],
        scope_of,
        supersession._document_headers(doc),
    )
    # Re-emitting [[backends]] would mint a phantom entry — skip instead.
    assert out == "name = \"two\""


def test_unmatched_leading_quote_does_not_collide_sections():
    """``['90s]`` is a name starting with an apostrophe — stripping the quote
    AND the last char scoped it as ``90``, so ``[90]`` could supersede its
    independent settings."""
    from tameru.supersession import _assignments, _line_scopes
    kv = _assignments("['90s]\ntimeout_ms = 1\n[90]\ntimeout_ms = 2\n")
    assert kv.get("'90s\x1ftimeout_ms|=|") == "1"
    assert kv.get("90\x1ftimeout_ms|=|") == "2"
    scopes = _line_scopes("['90s]\nx = 1\n[90]\ny = 2\n")
    assert scopes["x = 1"] == "'90s"
    assert scopes["y = 2"] == "90"



def test_orphaned_header_reaches_rendered_output():
    # The prepend to the dependent's text feeds scoring only — _render
    # emits lines[start:end+1], so the header must ride on the dependent's
    # emit_prefix to reach the output, right beside the lines needing it.
    from tameru import compress_context as cc

    lines = [
        "Intro note about the system setup here.",
        "",
        "[database]",
        "connect_timeout_ms = 30000",
        "",
        "Another unrelated note about the system.",
        "",
        "connect_timeout_ms = 5000",
    ]
    scored = [
        {"id": 0, "text": lines[0], "start": 0, "end": 0},
        {"id": 1, "text": "[database]\nconnect_timeout_ms = 30000", "start": 2, "end": 3},
        {"id": 2, "text": lines[5], "start": 5, "end": 5},
        {"id": 3, "text": lines[7], "start": 7, "end": 7},
    ]
    kept = apply_supersession(scored, {0, 1, 2, 3})
    assert 1 not in kept
    # The first kept block still scoped by the dropped header carries it.
    assert scored[2]["emit_prefix"] == ["[database]"]
    out = cc._render(lines, scored, kept)
    assert "[database]" in out
    # It renders beside that dependent — before its line, inside the
    # section's own flow, not at the dead block's line index.
    assert out.rindex("[database]") < out.rindex("Another unrelated")
    assert "connect_timeout_ms = 30000" not in out




def test_orphaned_subtable_drags_its_array_element():
    # '[servers.tls]' minted after '[[servers]]' in the same stale block:
    # restoring only the subtable header would attach the surviving value
    # to whatever array element the extract last showed.
    scored = [
        {"id": 0, "text": "intro", "start": 0, "end": 0},
        {
            "id": 1,
            "text": "[[servers]]\n[servers.tls]\nconnect_timeout_ms = 30000",
            "start": 2,
            "end": 4,
        },
        {"id": 2, "text": "connect_timeout_ms = 5000", "start": 6, "end": 6},
    ]
    kept = apply_supersession(scored, {0, 1, 2})
    assert 1 not in kept
    assert scored[2]["emit_prefix"] == ["[[servers]]", "[servers.tls]"]


def test_orphaned_nested_yaml_keeps_outer_parent_when_repeated_later():
    # A repeated parent header lower in the surviving block cannot scope the
    # updated line above it, so the restored child header still needs its outer parent.
    scored = [
        {"id": 0, "text": "intro", "start": 0, "end": 0},
        {
            "id": 1,
            "text": "database:\n  connection:\n    connect_timeout_ms: 30000",
            "start": 1,
            "end": 3,
        },
        {"id": 2, "text": "    connect_timeout_ms: 5000\ndatabase:", "start": 4, "end": 5},
    ]
    kept = apply_supersession(scored, {0, 1, 2})
    assert 1 not in kept
    assert scored[2]["emit_prefix"] == ["database:", "  connection:"]


def test_header_reemitted_when_decision_cache_dropped_the_stale_block():
    # A replayed frozen 'drop' removes the stale block before supersession
    # runs — without it in the analysis, the dependent loses its section
    # on every cached call. Frozen-dropped blocks join as supersede-ees.
    scored = [
        {"id": 0, "text": "Intro note about the system setup here.", "start": 0, "end": 0},
        {
            "id": 1,
            "text": "[database]\nconnect_timeout_ms = 30000",
            "start": 2,
            "end": 3,
            "freeze_decision": "drop",
        },
        {"id": 2, "text": "Another unrelated note about the system.", "start": 5, "end": 5},
        {"id": 3, "text": "connect_timeout_ms = 5000", "start": 7, "end": 7},
    ]
    kept = apply_supersession(scored, {0, 2, 3})
    assert scored[2]["emit_prefix"] == ["[database]"]


def test_header_reemitted_when_cache_leaves_a_single_survivor():
    # A replayed cache may keep ONLY the updated setting — every other
    # block frozen-dropped. The <2-block early return used to skip the
    # whole analysis, so the lone survivor lost its section header.
    scored = [
        {
            "id": 0,
            "text": "[database]\nconnect_timeout_ms = 30000",
            "start": 0,
            "end": 1,
            "freeze_decision": "drop",
        },
        {"id": 1, "text": "connect_timeout_ms = 5000", "start": 2, "end": 2},
    ]
    kept = apply_supersession(scored, {1})
    assert scored[1]["emit_prefix"] == ["[database]"]


def test_inlined_short_gap_does_not_duplicate_the_restored_header():
    # InliningGapMarker emits a short dropped span verbatim — including
    # the stale block's own [database] line. emit_prefix must not repeat
    # it: a second [[array]]-style header would mint a new TOML record.
    from tameru import compress_context as cc

    lines = [
        "intro",
        "[database]",
        "connect_timeout_ms = 30000",
        "connect_timeout_ms = 5000",
    ]
    scored = [
        {"id": 0, "text": "intro", "start": 0, "end": 0},
        {"id": 1, "text": "[database]\nconnect_timeout_ms = 30000", "start": 1, "end": 2},
        {"id": 2, "text": "connect_timeout_ms = 5000", "start": 3, "end": 3},
    ]
    kept = apply_supersession(scored, {0, 1, 2})
    marker = cc.InliningGapMarker(lambda omitted, total: "x" * (omitted + 10))
    out = cc._render(lines, scored, kept, gap_marker=marker)
    assert out.count("[database]") == 1


def test_array_subtable_attaches_to_the_last_element_always():
    # TOML keeps absorbing ``[name.*]`` tables into the last ``[[name]]``
    # element for the rest of the document: an intervening ``[other]``
    # header does not end the attachment, and a deeper ``[name.tls]``
    # does not nest the next subtable under itself.
    doc = (
        '[[backends]]\nname = "a"\n[backends.tls]\ncert = "c1"\n'
        '[backends.x]\nport = 1\n[other]\nk = 2\n[backends.z]\nhost = "h"'
    )
    scopes = supersession._document_scopes(doc)
    assert scopes['cert = "c1"'][0] == "backends\x1f1\x1ftls"
    assert scopes["port = 1"][0] == "backends\x1f1\x1fx"
    assert scopes['host = "h"'][0] == "backends\x1f1\x1fz"
    assert scopes["k = 2"][0] == "other"


def test_nested_array_attaches_under_the_parent_element():
    # ``[[a.b]]`` entries live inside the last ``[[a]]`` element, so the
    # same ``b`` field under two ``a`` entries is never one setting.
    doc = "[[a]]\nx = 1\n[[a.b]]\ny = 2\n[[a]]\nx = 3\n[[a.b]]\ny = 4"
    scopes = supersession._document_scopes(doc)
    assert scopes["y = 2"][0] == "a\x1f1\x1fa.b\x1f1"
    assert scopes["y = 4"][0] == "a\x1f2\x1fa.b\x1f2"


def test_nested_array_subtable_keeps_the_whole_element_scope():
    # ``[a.b.c]`` under a nested ``[[a.b]]`` element prefixes with that
    # element's full scope — a top-level ``[[a.b]]``'s own ``[a.b.c]`` is a
    # different table and can never take its place.
    doc = "[[a]]\n[[a.b]]\nk = 1\n[a.b.c]\nk = 2\n[[a.b]]\nk = 3"
    scopes = supersession._document_scopes(doc)
    assert scopes["k = 1"][0] == "a\x1f1\x1fa.b\x1f1"
    assert scopes["k = 2"][0] == "a\x1f1\x1fa.b\x1f1\x1fc"
    assert scopes["k = 3"][0] == "a\x1f1\x1fa.b\x1f2"
    top = supersession._document_scopes("[[a.b]]\n[a.b.c]\nk = 9")
    assert top["k = 9"][0] == "a.b\x1f1\x1fc"


def test_a_new_array_element_does_not_inherit_the_previous_elements_nested_arrays():
    # A plain descendant path below a fresh ``[[a]]`` element belongs to
    # that element in TOML — the nested array registrations of the
    # previous element must not capture it, or ``v`` and a same-named
    # setting under the old element read as reassignments.
    doc = "[[a]]\nx = 1\n[[a.arr]]\nz = 1\n[[a]]\nw = 2\n[a.arr.x]\nv = 3"
    scopes = supersession._document_scopes(doc)
    assert scopes["v = 3"][0].startswith("a\x1f2\x1f"), scopes["v = 3"][0]
    # continuous numbering survives the invalidation: the second element's
    # first [[a.arr]] is still the array's entry 2
    doc2 = "[[a]]\nx = 1\n[[a.arr]]\ny = 2\n[[a]]\nx = 3\n[[a.arr]]\ny = 4"
    scopes2 = supersession._document_scopes(doc2)
    assert scopes2["y = 4"][0] == "a\x1f2\x1fa.arr\x1f2"


def test_a_control_character_array_name_cannot_collide_the_counts_table():
    # Log text can name an array anything — including the counts sentinel's
    # string form. A tuple key is collision-proof: the second array header
    # must not read back the tuple the first one registered.
    doc = "[[\x1fc]]\nx = 1\n[[a]]\ny = 2\n[[a]]\nz = 3"
    supersession._document_scopes(doc)  # must not raise


def test_invalidation_keeps_array_heavy_documents_linear():
    # The descendant index costs the doomed entries, not a rescan of every
    # active array path per header.
    lines = []
    for i in range(200):
        lines += [f"[[arr{i}]]", "x = 1", f"[[arr{i}.sub]]", "y = 2", f"[[arr{i}]]", "z = 3"]
    supersession._document_scopes("\n".join(lines))


def test_colon_record_never_reassigns_an_eq_record():
    # ``retry_budget: 3`` (YAML shape) and ``retry_budget = 9`` (TOML/INI
    # shape) are different languages' settings — cross-operator lines must
    # never read as one value redefining the other.
    assert not supersession._reassigns("retry_budget: 3", "retry_budget = 9")
    assert not supersession._reassigns("retry_budget = 9", "retry_budget: 3")
    # Same-operator reassignments still supersede in both syntaxes.
    assert supersession._reassigns("retry_budget: 3", "retry_budget: 9")
    assert supersession._reassigns("retry_budget = 3", "retry_budget = 9")


def test_case_distinct_keys_are_distinct_settings():
    # TOML/YAML keys are case-sensitive: ``CACHE_TTL`` and ``cache_ttl``
    # name two settings, so neither supersedes the other.
    assert not supersession._reassigns("cache_ttl = 2", "CACHE_TTL = 1")
    assert not supersession._reassigns("CACHE_TTL = 1", "cache_ttl = 2")
    assert supersession._reassigns("cache_ttl = 2", "cache_ttl = 1")


def test_same_key_in_different_functions_is_not_a_reassignment():
    text = "def f():\n    retry_budget = 1\ndef g():\n    retry_budget = 2"
    scopes = supersession._line_scopes(text)
    assert scopes["    retry_budget = 1"] != scopes["    retry_budget = 2"]
    assert not supersession._supersedes(
        "    retry_budget = 2", "    retry_budget = 1",
        newer_is_later=True,
        newer_scope=scopes["    retry_budget = 2"],
        older_scope=scopes["    retry_budget = 1"],
    )
    # Inside ONE function a later assignment still supersedes.
    text2 = "def f():\n    retry_budget = 1\n    retry_budget = 2"
    scopes2 = supersession._line_scopes(text2)
    assert supersession._supersedes(
        "    retry_budget = 2", "    retry_budget = 1",
        newer_is_later=True,
        newer_scope=scopes2["    retry_budget = 2"],
        older_scope=scopes2["    retry_budget = 1"],
    )


def test_case_distinct_function_names_are_distinct_scopes():
    text = "def Parse():\n    retry_budget = 1\ndef parse():\n    retry_budget = 2"
    scopes = supersession._line_scopes(text)
    assert scopes["    retry_budget = 1"] != scopes["    retry_budget = 2"]
    assert not supersession._supersedes(
        "    retry_budget = 2", "    retry_budget = 1",
        newer_is_later=True,
        newer_scope=scopes["    retry_budget = 2"],
        older_scope=scopes["    retry_budget = 1"],
    )


def test_same_named_methods_in_different_classes_are_distinct_scopes():
    text = (
        "class A:\n    def run():\n        retry_budget = 1\n"
        "class B:\n    def run():\n        retry_budget = 2"
    )
    scopes = supersession._line_scopes(text)
    assert scopes["        retry_budget = 1"] != scopes["        retry_budget = 2"]
    assert not supersession._supersedes(
        "        retry_budget = 2", "        retry_budget = 1",
        newer_is_later=True,
        newer_scope=scopes["        retry_budget = 2"],
        older_scope=scopes["        retry_budget = 1"],
    )


def test_a_dedented_assignment_leaves_the_function_scope():
    kv = supersession._assignments("def f():\n    retry_budget = 1\nretry_budget = 9")
    assert any(k.startswith("fn def f\x1f") for k in kv)
    assert any("\x1f" not in k for k in kv)


def test_flush_left_multiline_string_keeps_the_function_scope():
    # A flush-left line inside a triple-quoted string is string content,
    # not a dedent: the enclosing function's later assignments stay
    # scoped, so another function's same-named local is not a
    # reassignment.
    text = (
        "def f():\n    alpha_val = 1\n    doc = \"\"\"\n"
        "flush-left string content\n\"\"\"\n"
        "    beta_val = 2\ndef g():\n    beta_val = 9"
    )
    kv = supersession._assignments(text)
    assert "fn def f\x1fbeta_val|=|    " in kv
    assert "fn def g\x1fbeta_val|=|    " in kv
    scopes = supersession._line_scopes(text)
    assert scopes["    beta_val = 2"].endswith("fn def f")
    assert scopes["    beta_val = 9"].endswith("fn def g")


def test_a_line_inside_a_multiline_string_mints_no_assignment():
    kv = supersession._assignments(
        "def f():\n    doc = \"\"\"\ninner_val = 1\n\"\"\"\n    gamma_val = 2"
    )
    assert "gamma_val" in next(iter(kv.keys()))
    assert not any("inner_val" in k for k in kv)


def test_flush_left_comment_mentioning_triple_quotes_opens_no_string():
    # ``# see \"\"\"docs\"\"\"`` is a comment, not a string opener — the
    # next function's scope must still register.
    kv = supersession._assignments(
        'def f():\n    alpha_val = 1\n# see """docs"""\ndef g():\n    beta_val = 9'
    )
    assert "fn def g\x1fbeta_val|=|    " in kv


def test_comment_quotes_after_a_closer_do_not_reopen_the_string():
    kv = supersession._assignments(
        'def f():\n    doc = """a"""  # note """x\n    beta_val = 2\n'
        'def g():\n    beta_val = 9'
    )
    assert "fn def f\x1fbeta_val|=|    " in kv
    assert "fn def g\x1fbeta_val|=|    " in kv


def test_a_block_holding_a_multiline_value_is_not_pure():
    # String-content lines are unanalysed text: approving the block for
    # deletion could strand half a value.
    assert not supersession._pure_assignments('x = """\ninner_val = 1\n"""')
    assert not supersession._pure_assignments(
        'scalar = 1\nx = """\nbody\n"""')
    # A balanced same-line string is still a clean assignment.
    assert supersession._pure_assignments('xlong_name = """a"""\nyother = 2')


def test_a_string_with_hash_content_closing_same_line_frees_the_next():
    # ``b_str = \"\"\" # c\"\"\"`` — the ``#`` is inside the string, not a
    # comment: the closer still counts and the next line is real code.
    kv = supersession._assignments(
        'a_str = """x""" b_str = """ # c"""\nddddd = 1')
    assert any("ddddd|=|" in k for k in kv)


def test_comment_position_scan_is_quote_aware_and_linear():
    import time
    assert supersession._code_part('x = "a # b" s = """') == 'x = "a # b" s = """'
    big = "arr = [" + ", ".join('"""x"""' for _ in range(1200)) + "]"
    t0 = time.time()
    supersession._triple_state(None, big)
    assert time.time() - t0 < 2.0


def test_a_quoted_value_holding_a_triple_run_is_not_a_delimiter():
    # ``x = ' # """'`` — the ``"""`` inside the single-quoted literal is
    # content: it must not open a multiline string across the header.
    kv = supersession._assignments(
        "x = ' # \"\"\"'\n[sect]\nddddd = 1")
    assert any("ddddd|=|" in k for k in kv)


def test_a_yaml_plain_scalar_apostrophe_does_not_hide_a_comment():
    # ``key: it's a thing # see """`` — the mid-word ``'`` is text, so the
    # ``#`` comment is real and the ``"""`` in it is not an opener.
    kv = supersession._assignments(
        'key: it\'s a thing # see """\nddddd = 1')
    assert any("ddddd|=|" in k for k in kv)


def test_a_prefixed_string_literal_does_not_hide_a_following_opener():
    # ``x = r"a # b" + """start`` — the raw-string prefix keeps ``#`` out
    # of comment detection so the real ``"""`` opener still counts.
    assert supersession._triple_state(
        None, supersession._code_part('x = r"a # b" + """start')) == '"""'


def test_an_escaped_apostrophe_does_not_close_a_quoted_literal():
    # ``x = 'it\'s ok' ; """`` — ``\'`` is content, so the stray ``"""``
    # inside the tail comment cannot open a phantom string.
    kv = supersession._assignments("x = 'it\\'s ok' ; \"\"\"\nddddd = 1")
    assert any("ddddd|=|" in k for k in kv)


def test_an_escaped_quote_before_a_closer_does_not_hide_it():
    # ``body\""""`` inside a basic string is ``\"`` then a REAL ``"""``
    # closer — the regex match on the escaped quote consumed the run, so
    # the closer was never seen and the string state stayed open.
    esc = chr(92)
    assert supersession._triple_state(
        '"""', supersession._code_part('body' + esc + '""""')) is None
    # And the same retry on an opener line: ``\"`` + ``"""`` opens.
    assert supersession._triple_state(
        None, supersession._code_part('x = ' + esc + '""""')) == '"""'


def test_a_literal_path_ending_in_a_backslash_still_closes():
    # ``x = 'C:\dir\' # see '''`` — a TOML/YAML literal never escapes, so
    # the ``'`` after ``\`` closes it and ``#`` is a real comment. Only a
    # mid-token ``\'`` (``'it\'s'``) reads as an escaped quote.
    esc = chr(92)
    line = "x = 'C:" + esc + "dir" + esc + "' # see '''"
    assert supersession._code_comment_pos(line) == line.index("#")


def test_an_unterminated_prefixed_quote_falls_back_to_a_comment():
    # ``key: r"foo # c`` — ``r"foo`` as YAML is a plain scalar and ``#``
    # is a comment; as Python the string is unterminated anyway. A
    # terminated ``r"…"`` keeps the # inside the string.
    assert supersession._code_comment_pos('key: r"foo # c') == 11
    assert supersession._code_comment_pos("key: r'foo # c") == 11
    assert supersession._code_comment_pos('x = r"a # b" tail') is None


def test_an_escaped_apostrophe_inside_a_python_string_keeps_its_hash():
    # ``x = 'a\' b # c'`` — the ``\'`` escapes mid-token, so the whole
    # string is one literal and ``#`` is not a comment.
    esc = chr(92)
    assert supersession._code_comment_pos(
        "x = 'a" + esc + "' b # c' x") is None
    # But ``'C:\dir\' # …`` still comments — a ws-followed ``\'`` whose
    # next real char is ``#``/``;``/EOL is the TOML literal closer.
    assert supersession._code_comment_pos(
        "x = 'C:" + esc + "dir" + esc + "' # c") is not None


def test_quotes_inside_a_triple_literal_do_not_misalign_the_scan():
    # ``x = '''a ' r" # c'''`` — the ``'`` and ``r"`` inside the literal
    # are content; the ``#`` must not cut the line's real ``'''`` closer.
    line = "x = '''a ' r" + '"' + " # c'''"
    assert supersession._code_comment_pos(line) is None
    # A terminated same-line literal still lets a trailing comment cut.
    assert supersession._code_comment_pos("x = '''a''' # c") == 12


def test_an_escaped_quote_inside_a_triple_does_not_end_it():
    # ``x = """a \"""" # c"""`` — ``\"`` is content, ``""`` is content, so
    # the ``#`` sits inside the basic string and the real closer is last.
    esc = chr(92)
    line = 'x = """a ' + esc + '""" # c"""'
    assert supersession._code_comment_pos(line) is None


def test_a_literal_ending_in_backslash_inside_an_array_still_closes():
    # ``arr = ['C:\dir\'] # …`` — inside ``[`` the ``]`` terminates the
    # value, so the literal closes at ``'`` and the comment survives —
    # but only when no ``'`` can still complete a Python string.
    esc = chr(92)
    assert supersession._code_comment_pos(
        "arr = ['C:" + esc + "dir" + esc + "'] # c") == 18
    assert supersession._code_comment_pos(
        "arr = ['a" + esc + "'] , \"b\"]") is None
    # A ``'`` later on the line means the Python string can complete, so
    # the escape read wins: ``'a\'] # b'`` is one string and the ``#``
    # inside it is content — cutting at it would hide a real ``"""``
    # opener that follows the string.
    line = "x = ['a" + esc + "'] # b' + " + '"""doc'
    assert supersession._code_comment_pos(line) is None
    assert supersession._triple_state(
        None, supersession._code_part(line)) == '"""'
    # The same escape read keeps ``'a\']x'`` whole: the closing ``'``
    # ends the string and ``# c`` after it is a real comment.
    assert supersession._code_comment_pos(
        "x = 'a" + esc + "']x' # c") == 12


def test_a_four_quote_run_is_content_plus_the_triple_closer():
    # ``x = """a"""" # c`` — TOML reads ``a"``; the fourth quote is
    # content, not a fresh literal that would hide the comment.
    assert supersession._code_comment_pos('x = """a"""" # c') == 13
    assert supersession._code_comment_pos("x = '''a'''' # c") == 13


def test_triple_state_delimiter_inside_comment_is_text():
    """``x = 1 # use \"\"\"`` must not open a string — a ``#``/``;`` that starts
    while no string or literal is open bounds the code, so delimiter mentions
    inside the comment are prose."""
    from tameru.supersession import _triple_state
    assert _triple_state(None, 'x = 1 # use """') is None
    assert _triple_state(None, "x = 1 ; use '''") is None
    assert _triple_state(None, "x = 'lit' '''") == "'''"
    # But once the string is open a `#` is content, not a comment.
    assert _triple_state(None, "x = a = 1''' # '''") is None
    assert _triple_state('"""', 'a # b """ c') is None


def test_triple_state_run_closes_a_single_literal_first():
    """``'t''''`` is ``'t'`` + ``'''``: inside a ``'`` literal a ``'''`` run's
    first quote is the literal's closer, not a swallowed token — the leftover
    quotes still form the delimiter."""
    from tameru.supersession import _triple_state
    assert _triple_state(None, "x = 't''''x = 1") == "'''"
    assert _triple_state(None, 'x = "t""""x = 1') == '"""'
    # A run of the other quote kind stays literal content.
    assert _triple_state(None, "x = 'a'''b'''") == "'''"
    assert _triple_state(None, "x = 'a\"b'") is None


def test_spaced_key_reassignment_supersedes():
    """A key with interior spaces (`gold_torus position`) is a common shape in
    state-of-scene reports and prose-adjacent config. The assignment regex
    rejected the space, so reassignment supersession never fired for such keys
    even in pure blocks."""
    from tameru import supersession
    newer = "gold_torus position: (5.5, 2.0, 3.0)"
    older = "gold_torus position: (1.0, 2.0, 3.0)"
    assert supersession._supersedes(newer, older, newer_is_later=True)
    # Direction comes only from the caller's position knowledge: with unknown
    # order a bare reassignment never supersedes.
    assert not supersession._supersedes(newer, older, newer_is_later=None)


def test_spaced_key_prose_labels_stay_out():
    """The distinctive-key gate still decides: a spaced prose label without
    `_`/`.`/`-` (`the result is: wrong`) never parses as a definition."""
    from tameru.supersession import _assignments_tracked, _scope_state
    assert _assignments_tracked("the result is: wrong", _scope_state(None)) == {}
    assert _assignments_tracked("effects: none", _scope_state(None)) == {}
    tracked = _assignments_tracked("gold_torus position: (1, 2, 3)", _scope_state(None))
    assert len(tracked) == 1


def test_spaced_key_block_supersession_end_to_end():
    """A pure spaced-key block falls when a later kept block reassigns the key."""
    from tameru.supersession import apply_supersession
    scored = [
        {"id": 0, "text": "gold_torus position: (1.0, 2.0, 3.0)"},
        {"id": 1, "text": "gold_torus position: (5.5, 2.0, 3.0)"},
    ]
    kept = apply_supersession(scored, {0, 1})
    assert kept == {1}


def test_severity_prefixed_lines_are_not_settings():
    """`INFO worker_pool: started` is a log event row, not a definition — a
    key opening with an uppercase severity token never parses, so sibling
    log entries cannot supersede each other."""
    from tameru.supersession import _assignments_tracked, _scope_state
    for line in ("INFO worker_pool: started", "ERROR payment_gateway: timeout",
                 "DEBUG core_loop: iteration 5", "info worker_pool: started",
                 "error payment_gateway: timeout"):
        assert _assignments_tracked(line, _scope_state(None)) == {}


def test_spaced_key_value_event_rows_are_not_settings():
    """`payment_gateway order=991` is a structured event field, not a setting
    named `payment_gateway order`; otherwise order history rewrites itself."""
    from tameru.supersession import apply_supersession, _assignments_tracked, _scope_state
    line = "payment_gateway order=991 status=paid"
    assert _assignments_tracked(line, _scope_state(None)) == {}
    scored = [
        {"id": 0, "text": "payment_gateway order=991 status=paid"},
        {"id": 1, "text": "payment_gateway order=992 status=failed"},
    ]
    assert apply_supersession(scored, {0, 1}) == {0, 1}
    spaced_definition = "gold_torus position = (1, 2, 3)"
    assert len(_assignments_tracked(spaced_definition, _scope_state(None))) == 1


def test_severity_named_settings_still_supersede():
    """A setting may itself be named `debug`; the log-prefix screen applies to
    severity-prefixed event rows, not to a bare scalar assignment."""
    from tameru.supersession import apply_supersession
    scored = [
        {"id": 0, "text": "debug = true"},
        {"id": 1, "text": "debug = false"},
    ]
    assert apply_supersession(scored, {0, 1}) == {1}


def test_double_spaced_keys_parse():
    from tameru.supersession import _assignments_tracked, _scope_state
    assert len(_assignments_tracked("gold_torus  position: (1,2,3)", _scope_state(None))) == 1


def test_spaced_yaml_parents_scope_their_fields():
    """The same field name under two different spaced YAML parents is two
    different settings — neither may supersede the other."""
    from tameru.supersession import apply_supersession
    scored = [
        {"id": 0, "text": "worker pool:\n  worker_count: 3"},
        {"id": 1, "text": "copier pool:\n  worker_count: 5"},
    ]
    assert apply_supersession(scored, {0, 1}) == {0, 1}


def test_yaml_parents_are_case_sensitive():
    """`Worker Pool:` and `worker pool:` are different YAML mappings — the
    same field under each is a different setting and neither supersedes."""
    from tameru.supersession import apply_supersession
    scored = [
        {"id": 0, "text": "Worker Pool:\n  worker_count: 3"},
        {"id": 1, "text": "worker pool:\n  worker_count: 5"},
    ]
    assert apply_supersession(scored, {0, 1}) == {0, 1}


def test_class_declarations_are_code_not_yaml_parents():
    """`class Widget:` is parent-shaped once spaced keys are admitted, but it
    is a code scope: two same-named class bodies never supersede each other."""
    from tameru.supersession import apply_supersession
    scored = [
        {"id": 0, "text": "class Widget:\n  cache_size = 5"},
        {"id": 1, "text": "class widget:\n  cache_size = 9"},
    ]
    assert apply_supersession(scored, {0, 1}) == {0, 1}


def test_function_keyword_is_part_of_the_scope():
    """`func worker` (Go) and `method worker` are different declarations from
    each other and from `def worker` — collapsing every non-class kind to one
    `fn` scope merged their bodies into one imagined reassignment history."""
    from tameru.supersession import apply_supersession
    scored = [
        {"id": 0, "text": "func worker:\n  worker_count: 3"},
        {"id": 1, "text": "method worker:\n  worker_count: 5"},
    ]
    assert apply_supersession(scored, {0, 1}) == {0, 1}


def test_spaced_ini_option_still_supersedes_without_inline_event_fields():
    from tameru.supersession import apply_supersession
    scored = [
        {"id": 0, "text": "[server]\nserver_port=8000\nread_timeout ms=5000"},
        {"id": 1, "text": "[server]\nserver_port=8001\nread_timeout ms=8000"},
    ]
    assert apply_supersession(scored, {0, 1}) == {1}



def test_spaced_option_value_may_contain_an_equals_sign():
    from tameru.supersession import apply_supersession
    scored = [
        {"id": 0, "text": "[server]\nserver_port=8000\nredirect_template target=old=value"},
        {"id": 1, "text": "[server]\nserver_port=8001\nredirect_template target=new=value"},
    ]
    assert apply_supersession(scored, {0, 1}) == {1}



def test_comma_delimited_spaced_key_value_events_are_not_settings():
    from tameru.supersession import apply_supersession
    scored = [
        {"id": 0, "text": "payment_gateway order=991,status=paid"},
        {"id": 1, "text": "payment_gateway order=992,status=failed"},
    ]
    assert apply_supersession(scored, {0, 1}) == {0, 1}



def test_single_field_spaced_key_value_rows_are_preserved_when_unscoped():
    scored = [
        {"id": 0, "text": "payment_gateway order=991"},
        {"id": 1, "text": "payment_gateway order=992"},
    ]
    assert apply_supersession(scored, {0, 1}) == {0, 1}


def test_single_field_spaced_ini_option_is_scoped_as_a_setting():
    scored = [
        {"id": 0, "text": "[server]\nserver_port=8000\nredirect_template target=old"},
        {"id": 1, "text": "[server]\nserver_port=8001\nredirect_template target=new"},
    ]
    assert apply_supersession(scored, {0, 1}) == {1}


def test_quoted_separator_does_not_make_a_scoped_option_an_event():
    scored = [
        {"id": 0, "text": '[server]\nserver_port=8000\nredirect_template target="old,status=paid"'},
        {"id": 1, "text": '[server]\nserver_port=8001\nredirect_template target="new,status=paid"'},
    ]
    assert apply_supersession(scored, {0, 1}) == {1}


def test_unquoted_separator_still_marks_a_multi_field_event_in_scope():
    scored = [
        {"id": 0, "text": "[server]\npayment_gateway order=991 status=paid"},
        {"id": 1, "text": "[server]\npayment_gateway order=992 status=failed"},
    ]
    assert apply_supersession(scored, {0, 1}) == {0, 1}



def test_yaml_reassignment_across_header_only_blocks_does_not_crash():
    scored = [
        {"id": 0, "text": "database:"},
        {"id": 1, "text": "  host_setting: a"},
        {"id": 2, "text": "  host_setting: b"},
    ]
    assert apply_supersession(scored, {0, 1, 2}) == {0, 2}


def test_mixed_output_section_heading_does_not_make_single_field_events_settings():
    scored = [
        {"id": 0, "text": "[server]\nworker started\npayment_gateway order=991"},
        {"id": 1, "text": "[server]\nworker started\npayment_gateway order=992"},
    ]
    assert apply_supersession(scored, {0, 1}) == {0, 1}



def test_heading_only_single_field_event_rows_do_not_supersede():
    scored = [
        {"id": 0, "text": "[server]\npayment_gateway order=991"},
        {"id": 1, "text": "[server]\npayment_gateway order=992"},
    ]
    assert apply_supersession(scored, {0, 1}) == {0, 1}


def test_split_ini_section_still_scopes_a_confirmed_spaced_option():
    scored = [
        {"id": 0, "text": "[server]\nserver_port=8000"},
        {"id": 1, "text": "redirect_template target=old"},
        {"id": 2, "text": "[server]\nserver_port=8001"},
        {"id": 3, "text": "redirect_template target=new"},
    ]
    assert apply_supersession(scored, {0, 1, 2, 3}) == {2, 3}



def test_settings_evidence_does_not_cross_ordinary_output_into_repeated_heading():
    scored = [
        {"id": 0, "text": "[server]\nserver_port=8000"},
        {"id": 1, "text": "ordinary startup output\n[server]\npayment_gateway order=991"},
        {"id": 2, "text": "[server]\npayment_gateway order=992"},
    ]
    assert apply_supersession(scored, {0, 1, 2}) == {0, 1, 2}


def test_comment_only_assignment_is_not_settings_evidence():
    scored = [
        {"id": 0, "text": "[server]\nserver_port= ; fill in\nredirect_template target=old"},
        {"id": 1, "text": "[server]\nserver_port= ; fill in\nredirect_template target=new"},
    ]
    assert apply_supersession(scored, {0, 1}) == {0, 1}



def test_common_setting_does_not_close_confirmed_section():
    from tameru.compress_context import compress_context
    old = "redirect_template target = old"
    new = "redirect_template target = new"
    doc = "\n".join((
        "[server]",
        "server_port=8000",
        "host = localhost",
        old,
        new,
        *("ordinary filler row %d" % i for i in range(100)),
    ))
    result = compress_context(doc, "redirect_template", ccr=False, citations=False)
    assert old not in result.compressed_text
    assert new in result.compressed_text


def test_valid_spaced_option_in_later_repeated_section_still_supersedes():
    scored = [
        {"id": 0, "text": "[server]\nserver_port=8000\nredirect_template target=old"},
        {"id": 1, "text": "[server]\nserver_port=8001\nredirect_template target=new"},
    ]
    assert apply_supersession(scored, {0, 1}) == {1}


def test_severity_prefixed_output_does_not_confirm_event_rows_as_settings():
    scored = [
        {"id": 0, "text": "[server]\nINFO server_port=8000\npayment_gateway order=991"},
        {"id": 1, "text": "[server]\nINFO server_port=8001\npayment_gateway order=992"},
    ]
    assert apply_supersession(scored, {0, 1}) == {0, 1}



def test_non_string_scored_text_does_not_interrupt_scope_scan():
    scored = [
        {"id": 0, "text": {"unexpected": True}},
        {"id": 1, "text": "connect_timeout_ms = 30000"},
        {"id": 2, "text": "connect_timeout_ms = 5000"},
    ]
    assert apply_supersession(scored, {0, 1, 2}) == {0, 2}



def test_multi_field_event_breaks_confirmed_section_before_later_event_blocks():
    scored = [
        {"id": 0, "text": "[server]\nserver_port=8000\npayment_gateway order=990 status=paid"},
        {"id": 1, "text": "payment_gateway order=991"},
        {"id": 2, "text": "payment_gateway order=992"},
    ]
    assert apply_supersession(scored, {0, 1, 2}) == {0, 1, 2}



def test_inline_comment_key_value_example_does_not_close_confirmed_section():
    scored = [
        {"id": 0, "text": "[server]\nserver_port=8000\nredirect_template target=old  # example status=paid"},
        {"id": 1, "text": "[server]\nserver_port=8001\nredirect_template target=new"},
    ]
    assert apply_supersession(scored, {0, 1}) == {1}



def test_semicolon_field_separator_is_not_a_comment_in_event_rows():
    scored = [
        {"id": 0, "text": "[server]\nserver_port=8000\npayment_gateway order=990 ;status=paid"},
        {"id": 1, "text": "payment_gateway order=991"},
        {"id": 2, "text": "payment_gateway order=992"},
    ]
    assert apply_supersession(scored, {0, 1, 2}) == {0, 1, 2}


def test_hash_reference_is_not_a_comment_in_event_rows():
    scored = [
        {"id": 0, "text": "[server]\nserver_port=8000\npayment_gateway order=990 #42 status=paid"},
        {"id": 1, "text": "payment_gateway order=991"},
        {"id": 2, "text": "payment_gateway order=992"},
    ]
    assert apply_supersession(scored, {0, 1, 2}) == {0, 1, 2}



def test_comment_only_setting_value_does_not_close_confirmed_section():
    scored = [
        {"id": 0, "text": "[server]\nserver_port=8000\nredirect_template target=old"},
        {"id": 1, "text": "[server]\nserver_port=8001\nredirect_template target= # example status=paid"},
        {"id": 2, "text": "[server]\nserver_port=8002\nredirect_template target=new"},
    ]
    assert apply_supersession(scored, {0, 1, 2}) == {1, 2}



def test_compact_hash_comment_does_not_close_confirmed_section():
    scored = [
        {"id": 0, "text": "[server]\nserver_port=8000\nredirect_template target=old #TODO: use status=paid"},
        {"id": 1, "text": "[server]\nserver_port=8001\nredirect_template target=new"},
    ]
    assert apply_supersession(scored, {0, 1}) == {1}


def test_spaced_semicolon_field_separator_is_not_a_comment_in_event_rows():
    scored = [
        {"id": 0, "text": "[server]\nserver_port=8000\npayment_gateway order=990 ; status=paid"},
        {"id": 1, "text": "payment_gateway order=991"},
        {"id": 2, "text": "payment_gateway order=992"},
    ]
    assert apply_supersession(scored, {0, 1, 2}) == {0, 1, 2}


def test_semicolon_inside_connection_string_does_not_close_confirmed_section():
    scored = [
        {"id": 0, "text": "[db]\nserver_port=8000\ndatabase_primary connection=Host=old;Port=5432"},
        {"id": 1, "text": "[db]\nserver_port=8001\ndatabase_primary connection=Host=new;Port=5432"},
    ]
    assert apply_supersession(scored, {0, 1}) == {1}


def test_empty_event_field_before_semicolon_separator_preserves_order_rows():
    scored = [
        {"id": 0, "text": "[server]\nserver_port=8000\npayment_gateway order= ; status=paid"},
        {"id": 1, "text": "payment_gateway order=991"},
        {"id": 2, "text": "payment_gateway order=992"},
    ]
    assert apply_supersession(scored, {0, 1, 2}) == {0, 1, 2}



def test_compact_semicolon_event_separator_preserves_order_rows():
    scored = [
        {"id": 0, "text": "[server]\nserver_port=8000\npayment_gateway order=990;status=paid"},
        {"id": 1, "text": "payment_gateway order=991"},
        {"id": 2, "text": "payment_gateway order=992"},
    ]
    assert apply_supersession(scored, {0, 1, 2}) == {0, 1, 2}


def test_numbered_reference_with_colon_does_not_hide_event_fields():
    scored = [
        {"id": 0, "text": "[server]\nserver_port=8000\npayment_gateway order=990 #42: status=paid"},
        {"id": 1, "text": "payment_gateway order=991"},
        {"id": 2, "text": "payment_gateway order=992"},
    ]
    assert apply_supersession(scored, {0, 1, 2}) == {0, 1, 2}



def test_jdbc_url_semicolon_property_does_not_close_confirmed_section():
    scored = [
        {"id": 0, "text": "[db]\nserver_port=8000\ndatabase_primary url=jdbc:postgresql://old/db;databaseName=orders"},
        {"id": 1, "text": "[db]\nserver_port=8001\ndatabase_primary url=jdbc:postgresql://new/db;databaseName=orders"},
    ]
    assert apply_supersession(scored, {0, 1}) == {1}


def test_numbered_comment_prose_does_not_close_confirmed_section():
    scored = [
        {"id": 0, "text": "[server]\nserver_port=8000\nredirect_template target=old #42: use databaseName=orders"},
        {"id": 1, "text": "[server]\nserver_port=8001\nredirect_template target=new"},
    ]
    assert apply_supersession(scored, {0, 1}) == {1}



def test_quoted_ticket_label_does_not_hide_event_fields():
    scored = [
        {"id": 0, "text": "[server]\nserver_port=8000\npayment_gateway order=990 \"#42: pending\" status=paid"},
        {"id": 1, "text": "payment_gateway order=991"},
        {"id": 2, "text": "payment_gateway order=992"},
    ]
    assert apply_supersession(scored, {0, 1, 2}) == {0, 1, 2}


def test_semicolon_after_quoted_url_is_still_an_event_separator():
    scored = [
        {"id": 0, "text": "[server]\nserver_port=8000\npayment_gateway order=\"jdbc:postgresql://old/db\";status=paid"},
        {"id": 1, "text": "payment_gateway order=991"},
        {"id": 2, "text": "payment_gateway order=992"},
    ]
    assert apply_supersession(scored, {0, 1, 2}) == {0, 1, 2}



def test_quoted_prose_in_numbered_comment_does_not_close_confirmed_section():
    scored = [
        {"id": 0, "text": "[server]\nserver_port=8000\nredirect_template target=old #42: \"use\" status=paid"},
        {"id": 1, "text": "[server]\nserver_port=8001\nredirect_template target=new"},
    ]
    assert apply_supersession(scored, {0, 1}) == {1}



def test_unquoted_field_boundary_scales_linearly_on_long_compound_values():
    import time

    def elapsed(chars):
        unit = "x=" + "a" * 20 + ";status=paid"
        value = (unit * (chars // len(unit) + 1))[:chars]
        samples = []
        for _ in range(4):
            start = time.perf_counter()
            supersession._unquoted_field_boundary(value)
            samples.append(time.perf_counter() - start)
        return min(samples)

    short = elapsed(20_000)
    long = elapsed(80_000)
    assert long < max(short * 8, short + 0.02)



def test_url_detection_does_not_cross_quoted_text():
    scored = [
        {"id": 0, "text": "[server]\nserver_port=8000\npayment_gateway order=foo:\"bar\"//host;status=paid"},
        {"id": 1, "text": "payment_gateway order=991"},
        {"id": 2, "text": "payment_gateway order=992"},
    ]
    assert apply_supersession(scored, {0, 1, 2}) == {0, 1, 2}


def test_escaped_apostrophe_inside_scoped_setting_does_not_close_confirmed_section():
    scored = [
        {"id": 0, "text": "[server]\nserver_port=8000\nredirect_template target='it\\'s old status=paid'"},
        {"id": 1, "text": "[server]\nserver_port=8001\nredirect_template target='it\\'s new status=paid'"},
    ]
    assert apply_supersession(scored, {0, 1}) == {1}



def test_prefixed_quoted_scoped_setting_does_not_close_confirmed_section():
    scored = [
        {"id": 0, "text": "[server]\nserver_port=8000\nredirect_template target=r'old status=paid'"},
        {"id": 1, "text": "[server]\nserver_port=8001\nredirect_template target=r'new status=paid'"},
    ]
    assert apply_supersession(scored, {0, 1}) == {1}



def test_unterminated_url_apostrophe_does_not_hide_event_fields():
    scored = [
        {"id": 0, "text": "[server]\nserver_port=8000\npayment_gateway request=?q=r's status=paid"},
        {"id": 1, "text": "payment_gateway order=991"},
        {"id": 2, "text": "payment_gateway order=992"},
    ]
    assert apply_supersession(scored, {0, 1, 2}) == {0, 1, 2}



def test_multiline_value_keeps_section_active_for_scoped_replacement():
    scored = [
        {"id": 0, "text": "[server]\nserver_port=8000\nnotes = \"\"\"\ninner text\n\"\"\""},
        {"id": 1, "text": "redirect_template target=old"},
        {"id": 2, "text": "[server]\nserver_port=8001"},
        {"id": 3, "text": "redirect_template target=new"},
    ]
    assert apply_supersession(scored, {0, 1, 2, 3}) == {0, 2, 3}


def test_multiline_string_contents_do_not_confirm_a_settings_section():
    scored = [
        {"id": 0, "text": "[server]\nx = \"\"\"\nserver_port=8000\n\"\"\"\nredirect_template target=old"},
        {"id": 1, "text": "payment_gateway order=991"},
        {"id": 2, "text": "payment_gateway order=992"},
    ]
    assert apply_supersession(scored, {0, 1, 2}) == {0, 1, 2}



def test_block_closing_multiline_value_is_not_deleted_with_following_setting():
    scored = [
        {"id": 0, "text": "[server]\nserver_port=8000\nnotes = \"\"\"\ninner text"},
        {"id": 1, "text": "\"\"\"\nredirect_template target=old"},
        {"id": 2, "text": "[server]\nserver_port=8001"},
        {"id": 3, "text": "redirect_template target=new"},
    ]
    assert apply_supersession(scored, {0, 1, 2, 3}) == {0, 1, 2, 3}


def test_deletion_check_rejects_block_starting_inside_multiline_string():
    assert not supersession._pure_assignments(
        "redirect_template target=old",
        ("server", ()),
        {(("server", ()), 1)},
        (1, 1),
        '"""',
    )



def test_unterminated_multiline_assignment_does_not_confirm_events_as_settings():
    scored = [
        {"id": 0, "text": "[server]"},
        {"id": 1, "text": "payment_gateway order=991"},
        {"id": 2, "text": "payment_gateway order=992"},
        {"id": 3, "text": "notes = \"\"\""},
    ]
    assert apply_supersession(scored, {0, 1, 2, 3}) == {0, 1, 2, 3}



def test_event_multiline_payload_does_not_continue_settings_confirmation():
    scored = [
        {"id": 0, "text": "[server]\nserver_port=8000"},
        {"id": 1, "text": "payment_gateway order=991 payload=\"\"\""},
        {"id": 2, "text": "\"\"\""},
        {"id": 3, "text": "payment_gateway order=992"},
        {"id": 4, "text": "payment_gateway order=993"},
    ]
    assert apply_supersession(scored, {0, 1, 2, 3, 4}) == {0, 1, 2, 3, 4}


def test_dedented_unfinished_multiline_does_not_confirm_mapping_events():
    scored = [
        {"id": 0, "text": "database:"},
        {"id": 1, "text": "  payment_gateway order=991"},
        {"id": 2, "text": "  payment_gateway order=992"},
        {"id": 3, "text": "notes = \"\"\""},
    ]
    assert apply_supersession(scored, {0, 1, 2, 3}) == {0, 1, 2, 3}



def test_closed_multiline_assignment_can_confirm_its_section():
    text = "[server]\nnotes = \"\"\"\nbody\n\"\"\""
    assert supersession._confirmed_settings_scopes([text]) == {(("server", ()), 1)}


def test_unclosed_multiline_assignment_does_not_confirm_its_section():
    text = "[server]\nnotes = \"\"\"\nbody"
    assert supersession._confirmed_settings_scopes([text]) == set()


def test_closed_section_log_line_does_not_scope_later_telemetry_events():
    from tameru.supersession import apply_supersession
    scored = [
        {"id": 0, "text": "[server]\nserver_port=8000\nINFO: worker running"},
        {"id": 1, "text": "telemetry_reading=41"},
        {"id": 2, "text": "telemetry_reading=42"},
    ]
    assert apply_supersession(scored, {0, 1, 2}) == {0, 1, 2}


def test_live_section_without_log_interruption_still_supersedes():
    from tameru.supersession import apply_supersession
    scored = [
        {"id": 0, "text": "[server]\nserver_port=8000"},
        {"id": 1, "text": "telemetry_reading=41"},
        {"id": 2, "text": "telemetry_reading=42"},
    ]
    assert apply_supersession(scored, {0, 1, 2}) == {0, 2}


def test_log_closed_section_does_not_line_supersede_telemetry_events():
    from tameru.compress_context import compress_context
    old = "telemetry_reading=41"
    new = "telemetry_reading=42"
    doc = "\n".join((
        "[server]",
        "server_port=8000",
        "INFO: worker running",
        old,
        new,
        *("ordinary filler row %d" % i for i in range(100)),
    ))
    result = compress_context(doc, "telemetry_reading", ccr=False, citations=False)
    assert old in result.compressed_text
    assert new in result.compressed_text


def test_uppercase_debug_setting_does_not_close_configuration_scope():
    from tameru.compress_context import compress_context
    old = "connect_timeout_ms = 30000"
    new = "connect_timeout_ms = 5000"
    doc = "\n".join((
        "[server]",
        "server_port=8000",
        "DEBUG = true",
        old,
        new,
        *("ordinary filler row %d" % i for i in range(100)),
    ))
    result = compress_context(doc, "connect_timeout", ccr=False, citations=False)
    assert old not in result.compressed_text
    assert new in result.compressed_text


def test_repeated_replacement_echo_after_log_boundary_still_supersedes():
    from tameru.compress_context import compress_context
    old = "connect_timeout_ms = 30000"
    new = "connect_timeout_ms = 5000"
    doc = "\n".join((
        "[server]",
        "server_port=8000",
        old,
        new,
        "INFO: worker running",
        new,
        *("ordinary filler row %d" % i for i in range(100)),
    ))
    result = compress_context(doc, "connect_timeout", ccr=False, citations=False)
    assert old not in result.compressed_text
    assert new in result.compressed_text


def test_repeated_spaced_replacement_echo_keeps_live_segment_scope():
    from tameru.compress_context import compress_context
    old = "redirect_template target = old"
    new = "redirect_template target = new"
    doc = "\n".join((
        "[server]",
        "server_port=8000",
        old,
        new,
        "INFO: worker running",
        new,
        *("ordinary filler row %d" % i for i in range(100)),
    ))
    result = compress_context(doc, "redirect_template", ccr=False, citations=False)
    assert old not in result.compressed_text
    assert new in result.compressed_text


def test_key_value_severity_log_closes_configuration_scope():
    from tameru.compress_context import compress_context
    old = "telemetry_reading=41"
    new = "telemetry_reading=42"
    doc = "\n".join((
        "[server]",
        "server_port=8000",
        "INFO worker_id=worker01",
        old,
        new,
        *("ordinary filler row %d" % i for i in range(100)),
    ))
    result = compress_context(doc, "telemetry_reading", ccr=False, citations=False)
    assert old in result.compressed_text
    assert new in result.compressed_text


def test_lowercase_spaced_ini_option_does_not_close_configuration_scope():
    from tameru.compress_context import compress_context
    old = "connect_timeout_ms=30000"
    new = "connect_timeout_ms=5000"
    doc = "\n".join((
        "[server]",
        "debug output = console",
        old,
        new,
        *("ordinary filler row %d" % i for i in range(100)),
    ))
    result = compress_context(doc, "connect_timeout", ccr=False, citations=False)
    assert old not in result.compressed_text
    assert new in result.compressed_text


def test_compact_lowercase_key_value_log_closes_configuration_scope():
    from tameru.compress_context import compress_context
    old = "telemetry_reading=41"
    new = "telemetry_reading=42"
    doc = "\n".join((
        "[server]",
        "server_port=8000",
        "info worker_id=worker01",
        old,
        new,
        *("ordinary filler row %d" % i for i in range(100)),
    ))
    result = compress_context(doc, "telemetry_reading", ccr=False, citations=False)
    assert old in result.compressed_text
    assert new in result.compressed_text


def test_section_log_after_ordinary_output_still_closes_configuration_scope():
    from tameru.compress_context import compress_context
    old = "telemetry_reading=41"
    new = "telemetry_reading=42"
    doc = "\n".join((
        "[server]",
        "server_port=8000",
        "ordinary output row",
        "INFO worker_id=worker01",
        old,
        new,
        *("ordinary filler row %d" % i for i in range(100)),
    ))
    result = compress_context(doc, "telemetry_reading", ccr=False, citations=False)
    assert old in result.compressed_text
    assert new in result.compressed_text


def test_log_hidden_section_assignment_still_counts_as_scope_ambiguity():
    scored = _scored(
        "connect_timeout_ms = 9000",
        "[alpha]\ndebug output=console\nconnect_timeout_ms = 3000",
        "[beta]\nconnect_timeout_ms = 4000",
    )
    assert apply_supersession(scored, {0, 1, 2}) == {0, 1, 2}


def test_hidden_compact_spaced_assignment_still_counts_as_scope_ambiguity():
    scored = _scored(
        "gold_torus position = 9000",
        "[alpha]\ndebug output=console\ngold_torus position=3000",
        "[beta]\ngold_torus position = 4000",
    )
    assert apply_supersession(scored, {0, 1, 2}) == {0, 1, 2}


def test_nested_log_boundary_pops_with_its_scope():
    from tameru.compress_context import compress_context
    old = "connect_timeout_ms=3000"
    new = "connect_timeout_ms=5000"
    doc = "\n".join((
        "server:",
        "  worker:",
        "    INFO worker_id=worker01",
        "  " + old,
        "  " + new,
        *("ordinary filler row %d" % i for i in range(100)),
    ))
    result = compress_context(doc, "connect_timeout_ms", ccr=False, citations=False)
    assert old not in result.compressed_text
    assert new in result.compressed_text


def test_outer_log_boundary_survives_nested_log_scope():
    from tameru.compress_context import compress_context
    old = "connect_timeout_ms=3000"
    new = "connect_timeout_ms=5000"
    doc = "\n".join((
        "server:",
        "  INFO worker_id=worker01",
        "  worker:",
        "    ERROR worker_id=worker02",
        "  " + old,
        "  " + new,
        *("ordinary filler row %d" % i for i in range(100)),
    ))
    result = compress_context(doc, "connect_timeout_ms", ccr=False, citations=False)
    assert old in result.compressed_text
    assert new in result.compressed_text


def test_lowercase_log_with_space_after_equals_closes_configuration_scope():
    from tameru.compress_context import compress_context
    doc = "\n".join((
        "[server]",
        "info worker_id= worker01",
        "telemetry_reading=41",
        "telemetry_reading=42",
        *("ordinary filler row %d" % i for i in range(100)),
    ))
    result = compress_context(doc, "telemetry_reading", ccr=False, citations=False)
    assert "telemetry_reading=41" in result.compressed_text
    assert "telemetry_reading=42" in result.compressed_text


def test_outdented_comment_does_not_pop_nested_log_scope():
    from tameru.compress_context import compress_context
    doc = "\n".join((
        "server:",
        "  worker:",
        "    INFO worker_id=worker01",
        "# operator note",
        "    telemetry_reading=41",
        "    telemetry_reading=42",
        *("ordinary filler row %d" % i for i in range(100)),
    ))
    result = compress_context(doc, "telemetry_reading", ccr=False, citations=False)
    assert "telemetry_reading=41" in result.compressed_text
    assert "telemetry_reading=42" in result.compressed_text


def test_repeated_yaml_heading_starts_fresh_log_boundary_scope():
    from tameru.compress_context import compress_context
    doc = "\n".join((
        "server:",
        "  worker:",
        "    INFO worker_id=worker01",
        "  worker:",
        "    connect_timeout_ms=3000",
        "    connect_timeout_ms=5000",
        *("ordinary filler row %d" % i for i in range(100)),
    ))
    result = compress_context(doc, "connect_timeout_ms", ccr=False, citations=False)
    assert "connect_timeout_ms=3000" not in result.compressed_text
    assert "connect_timeout_ms=5000" in result.compressed_text


def test_reopened_yaml_scope_cannot_cross_log_boundary_but_reassigns_inside():
    from tameru.compress_context import compress_context
    doc = "\n".join((
        "server:",
        "  worker:",
        "    connect_timeout_ms=3000",
        "    INFO worker_id=worker01",
        "  worker:",
        "    connect_timeout_ms=5000",
        "    connect_timeout_ms=7000",
        *("ordinary filler row %d" % i for i in range(100)),
    ))
    result = compress_context(doc, "connect_timeout_ms", ccr=False, citations=False)
    assert "connect_timeout_ms=3000" in result.compressed_text
    assert "connect_timeout_ms=5000" not in result.compressed_text
    assert "connect_timeout_ms=7000" in result.compressed_text


def test_reopened_yaml_header_restored_for_its_own_occurrence():
    scored = _scored(
        "server:\n  worker:\n    connect_timeout_ms=3000\n    INFO worker_id=worker01",
        "  worker:\n    connect_timeout_ms=5000",
        "    connect_timeout_ms=7000",
    )
    kept = apply_supersession(scored, {0, 1, 2})
    assert kept == {0, 2}
    assert scored[2]["text"].startswith("  worker:\n")
    assert scored[2]["emit_prefix"] == ["  worker:"]


def test_document_scope_restores_yaml_occurrences_for_each_parent():
    doc = "\n".join((
        "server:",
        "  worker:",
        "    connect_timeout_ms=3000",
        "    INFO worker_id=worker01",
        "  worker:",
        "    database:",
        "      connect_timeout_ms=5000",
    ))
    line = "      connect_timeout_ms=5000"
    scope = supersession._document_scopes(doc)[line]
    assert scope[5] == (1, 2, 1)
    state = supersession._scope_state(scope)
    names = ("server", "worker", "database")
    for index, count in enumerate(scope[5]):
        assert state[10][("", names[:index + 1])] == count


def test_later_reopened_yaml_heading_does_not_orphan_prior_setting():
    scored = [
        {"text": "server:\n  worker:\n    connect_timeout_ms=3000"},
        {"text": "    connect_timeout_ms=5000\n  worker:\n    connect_timeout_ms=7000"},
    ]
    apply = supersession.apply_supersession(scored, {0, 1})
    assert apply == {1}
    assert "connect_timeout_ms=3000" not in scored[1]["text"]
    assert scored[1].get("emit_prefix") == ["server:", "  worker:"]
    assert "connect_timeout_ms=5000" in scored[1]["text"]
    assert "connect_timeout_ms=7000" in scored[1]["text"]


def test_ini_heading_opening_block_suppresses_duplicate_restoration():
    scored = [
        {"text": "[server]\nconnect_timeout_ms=3000"},
        {"text": "[server]\nconnect_timeout_ms=5000"},
    ]
    apply = supersession.apply_supersession(scored, {0, 1})
    assert apply == {1}
    assert scored[1].get("emit_prefix") is None
    assert scored[1]["text"] == "[server]\nconnect_timeout_ms=5000"


def test_commented_ini_heading_opening_block_suppresses_duplicate_restoration():
    scored = [
        {"text": "[server]\nconnect_timeout_ms=3000"},
        {"text": "# operator note\n[server]\nconnect_timeout_ms=5000"},
    ]
    apply = supersession.apply_supersession(scored, {0, 1})
    assert apply == {1}
    assert scored[1].get("emit_prefix") is None
    assert scored[1]["text"] == "# operator note\n[server]\nconnect_timeout_ms=5000"


def test_prose_before_reopened_ini_heading_does_not_force_duplicate_restoration():
    scored = [
        {"text": "[server]\nconnect_timeout_ms=3000"},
        {"text": "operator note\n[server]\nconnect_timeout_ms=5000"},
    ]
    apply = supersession.apply_supersession(scored, {0, 1})
    assert apply == {1}
    assert scored[1].get("emit_prefix") is None
    assert scored[1]["text"] == "operator note\n[server]\nconnect_timeout_ms=5000"


def _worker_scan_state():
    state = ["", [(0, "server"), (2, "worker")], {}]
    supersession._config_segment_state(state)
    state[10][("", ("server",))] = 1
    state[10][("", ("server", "worker"))] = 1
    return state


def _worker_element():
    return ("par", "worker", "  worker:", 1)


def test_opening_header_scan_ignores_dedented_sibling_settings():
    text = "  sibling_timeout_ms=5000\n  worker:\n    connect_timeout_ms=7000"
    assert supersession._opens_with_header(text, _worker_element(), _worker_scan_state(), _worker_element())
    dependent = "    connect_timeout_ms=5000\n  worker:\n    connect_timeout_ms=7000"
    assert not supersession._opens_with_header(dependent, _worker_element(), _worker_scan_state(), _worker_element())


def test_opening_header_scan_resumes_after_nested_child_scope():
    text = "    backup:\n      mode=fast\n    connect_timeout_ms=5000\n  worker:\n    connect_timeout_ms=7000"
    assert not supersession._opens_with_header(text, _worker_element(), _worker_scan_state(), _worker_element())
    nested = "    backup:\n      connect_timeout_ms=5000\n  worker:\n    connect_timeout_ms=7000"
    assert not supersession._opens_with_header(nested, _worker_element(), _worker_scan_state(), _worker_element())


def test_dedented_sibling_before_reopened_yaml_heading_keeps_header_single():
    scored = [
        {"text": "server:\n  worker:\n    connect_timeout_ms=3000\n    database_state=down"},
        {"text": "  sibling_timeout_ms=5000\n  worker:\n    database_state is now healthy"},
    ]
    apply = supersession.apply_supersession(scored, {0, 1})
    assert apply == {1}
    assert scored[1].get("emit_prefix") == ["server:"]
    assert "sibling_timeout_ms=5000" in scored[1]["text"]
    assert "database_state is now healthy" in scored[1]["text"]



def test_opening_header_scan_ignores_triple_quoted_sample_headings():
    text = '    example = """\n  worker:  # sample\n"""\n    connect_timeout_ms=5000\n  worker:\n    connect_timeout_ms=7000'
    assert not supersession._opens_with_header(text, _worker_element(), _worker_scan_state(), _worker_element())


def test_opening_header_scan_counts_triple_string_assignment_opener():
    text = '    example = """\n    sample\n"""\n  worker:\n    connect_timeout_ms=7000'
    assert not supersession._opens_with_header(text, _worker_element(), _worker_scan_state(), _worker_element())


def test_multiline_assignment_before_reopened_yaml_heading_keeps_original_scope():
    scored = [
        {"text": "server:\n  worker:\n    connect_timeout_ms=3000\n    database_state=down"},
        {"text": "    example = \"\"\"\n    sample\n\"\"\"\n  worker:\n    database_state is now healthy"},
    ]
    apply = supersession.apply_supersession(scored, {0, 1})
    assert apply == {1}
    assert scored[1].get("emit_prefix") == ["server:", "  worker:"]
    assert "example = \"\"\"" in scored[1]["text"]


def test_uppercase_debug_colon_boolean_remains_configuration_setting():
    from tameru.compress_context import compress_context
    old = "connect_timeout_ms = 30000"
    new = "connect_timeout_ms = 5000"
    doc = "\n".join((
        "[server]",
        "server_port=8000",
        "DEBUG: false",
        old,
        new,
        *("ordinary filler row %d" % i for i in range(100)),
    ))
    result = compress_context(doc, "connect_timeout", ccr=False, citations=False)
    assert old not in result.compressed_text
    assert new in result.compressed_text


def test_uppercase_debug_colon_message_still_closes_configuration_scope():
    from tameru.compress_context import compress_context
    old = "telemetry_reading = 41"
    new = "telemetry_reading = 42"
    doc = "\n".join((
        "[server]",
        "server_port=8000",
        "DEBUG: worker started",
        old,
        new,
        *("ordinary filler row %d" % i for i in range(100)),
    ))
    result = compress_context(doc, "telemetry_reading", ccr=False, citations=False)
    assert old in result.compressed_text
    assert new in result.compressed_text


def test_same_named_yaml_branch_does_not_restore_stale_header_in_other_branch():
    """A dropped alpha/node header must not be replayed inside beta/node."""
    scored = _scored(
        "alpha:\n  node:\n    timeout_ms: 1000",
        "beta:\n  node:\n    endpoint_url: https://example.test",
        "    cache_size_mb: 64",
        "alpha timeout_ms is now 2000",
    )
    kept = apply_supersession(scored, {0, 2, 3})
    assert kept == {2, 3}
    assert scored[2].get("emit_prefix") is None
    assert "node:" not in scored[2]["text"]

    scored = _scored(
        "alpha:\n  node:\n    timeout_ms: 1000",
        "beta:\n  node:\n    endpoint_url: https://example.test",
        "    cache_size_mb: 64",
        "alpha timeout_ms is now 2000",
    )
    kept = apply_supersession(scored, {0, 1, 2, 3})
    assert kept == {1, 2, 3}
    assert scored[1].get("emit_prefix") is None
    assert scored[2].get("emit_prefix") is None


def test_nested_yaml_header_inside_stale_scope_is_not_a_branch_boundary():
    """A child mapping within the stale branch does not replace its ancestors."""
    scored = _scored(
        "alpha:\n  node:\n    timeout_ms: 1000",
        "    child:\n      endpoint_url: https://example.test",
        "alpha timeout_ms is now 2000",
    )
    kept = apply_supersession(scored, {0, 1, 2})
    assert kept == {1, 2}
    assert scored[1]["emit_prefix"] == ["alpha:", "  node:"]



def test_severity_prefixed_boolean_message_still_closes_configuration_scope():
    from tameru.compress_context import compress_context
    old = "telemetry_reading = 41"
    new = "telemetry_reading = 42"
    doc = "\n".join((
        "[server]",
        "server_port=8000",
        "INFO feature_enabled: true",
        old,
        new,
        *("ordinary filler row %d" % i for i in range(100)),
    ))
    result = compress_context(doc, "telemetry_reading", ccr=False, citations=False)
    assert old in result.compressed_text
    assert new in result.compressed_text


def test_null_yaml_child_keeps_parent_before_later_sibling_end_to_end():
    from tameru.compress_context import compress_context
    doc = "\n".join((
        "alpha:",
        "  node:",
        "    timeout_ms: 1000",
        "",
        "    endpoints:",
        "  another:",
        "    other: 1",
        "",
        "alpha timeout_ms is now 2000",
        *("ordinary filler row %d" % i for i in range(100)),
    ))
    result = compress_context(doc, "alpha endpoints", ccr=False, citations=False)
    assert "  node:\n    endpoints:" in result.compressed_text


def test_yaml_list_items_render_with_dropped_parent_before_sibling():
    from tameru.compress_context import _render

    lines = [
        "alpha:",
        "  node:",
        "    timeout_ms: 1000",
        "    endpoints:",
        "    - item1",
        "    - item2",
        "  another:",
        "    other: 1",
        "alpha timeout_ms is now 2000",
    ]
    scored = [
        {"id": 0, "start": 0, "end": 3, "text": "\n".join(lines[:4]), "tokens": 10, "score": 1},
        {"id": 1, "start": 4, "end": 7, "text": "\n".join(lines[4:8]), "tokens": 10, "score": 1},
        {"id": 2, "start": 8, "end": 8, "text": lines[8], "tokens": 10, "score": 1},
    ]
    kept = apply_supersession(scored, {0, 1, 2})
    assert kept == {1, 2}
    assert scored[1]["emit_prefix"] == ["alpha:", "  node:", "    endpoints:"]
    assert _render(lines, scored, kept) == "\n".join((
        "alpha:",
        "  node:",
        "    endpoints:",
        "    - item1",
        "    - item2",
        "  another:",
        "    other: 1",
        "alpha timeout_ms is now 2000",
    ))


def test_markdown_bullet_after_prose_heading_does_not_restore_as_yaml_parent():
    from tameru.compress_context import _render

    lines = [
        "Notes: # alpha omega",
        "- item1",
        "  detail text",
        "notes alpha omega are now obsolete",
    ]
    scored = [
        {"id": 0, "start": 0, "end": 0, "text": lines[0], "tokens": 10, "score": 1},
        {"id": 1, "start": 1, "end": 2, "text": "\n".join(lines[1:3]), "tokens": 10, "score": 1},
        {"id": 2, "start": 3, "end": 3, "text": lines[3], "tokens": 10, "score": 1},
    ]
    kept = apply_supersession(scored, {0, 1, 2})
    assert kept == {1, 2}
    assert "emit_prefix" not in scored[1]
    assert _render(lines, scored, kept) == "\n".join((
        "- item1",
        "  detail text",
        "notes alpha omega are now obsolete",
    ))


def test_repeated_sequence_scope_cache_preserves_confirmed_list_only():
    from tameru.compress_context import _render

    lines = [
        "notes:",
        "  timeout_ms: 100",
        "  endpoints:",
        "  - alpha_item",
        "notes timeout_ms endpoints are now obsolete",
        "notes:",
        "  endpoints:",
        "  - prose_item",
        "    detail text",
    ]
    scored = [
        {"id": 0, "start": 0, "end": 2, "text": "\n".join(lines[:3]), "tokens": 10, "score": 1},
        {"id": 1, "start": 3, "end": 3, "text": lines[3], "tokens": 10, "score": 1},
        {"id": 2, "start": 4, "end": 4, "text": lines[4], "tokens": 10, "score": 1},
        {"id": 3, "start": 5, "end": 6, "text": "\n".join(lines[5:7]), "tokens": 10, "score": 1},
        {"id": 4, "start": 7, "end": 8, "text": "\n".join(lines[7:]), "tokens": 10, "score": 1},
    ]
    kept = apply_supersession(scored, {0, 1, 2, 4})
    assert scored[1]["emit_prefix"] == ["notes:", "  endpoints:"]
    assert "emit_prefix" not in scored[4]
    rendered = _render(lines, scored, kept)
    assert "notes:\n  endpoints:\n  - alpha_item" in rendered
    assert "notes:\n  endpoints:\n  - prose_item" not in rendered


def test_multiline_settings_evidence_confirms_indentless_sequence_scope():
    text = "notes:\n  description = \"\"\"\n  detail\n  \"\"\"\n  endpoints:\n  - item"
    scopes = supersession._confirmed_settings_scopes([text])
    assert ("yamlseq", "", ("notes",), 1) in scopes

    lines = [
        "notes:",
        "  description = \"\"\"",
        "  detail",
        "  \"\"\"",
        "  endpoints:",
        "  - item",
        "notes description endpoints are now obsolete",
    ]
    scored = [
        {"id": 0, "start": 0, "end": 4, "text": "\n".join(lines[:5]), "tokens": 10, "score": 1},
        {"id": 1, "start": 5, "end": 5, "text": lines[5], "tokens": 10, "score": 1},
        {"id": 2, "start": 6, "end": 6, "text": lines[6], "tokens": 10, "score": 1},
    ]
    kept = apply_supersession(scored, {0, 1, 2})
    assert kept == {1, 2}
    assert scored[1]["emit_prefix"] == ["notes:", "  endpoints:"]


def test_prose_bullet_after_populated_mapping_keeps_the_real_setting():
    """A prose bullet aligned with a populated YAML mapping must not steal the mapping's real field.

    `settings:` already holds a real `timeout_ms: 100`. An aligned `- example` bullet follows, with an
    example `timeout_ms: 200` under it. A YAML key cannot hold both a mapping of named fields and an
    indentless sequence, so the dash is prose, not a sequence of `settings`. The compacted output must
    keep the real 100, not the example 200.
    """
    from tameru.compress_context import compress_context
    doc = "settings:\n  timeout_ms: 100\n- example\n  timeout_ms: 200"
    result = compress_context(doc, "timeout_ms", ccr=False, citations=False)
    assert "timeout_ms: 100" in result.compressed_text
    assert "timeout_ms: 200" in result.compressed_text


def test_sibling_indentless_lists_under_a_populated_mapping_stay_distinct():
    """Two sibling indentless lists below a populated mapping must keep their own settings.

    `settings:` holds a real `max_workers: 8`, so it is a mapping — but `primary:` and `backup:` each own an
    indentless sequence, which is legal YAML. Rejecting a sequence candidate merely because an ANCESTOR holds a
    field made both lists share the enclosing mapping's scope, so the backup timeout erased the primary one.
    Only the aligned candidate key is rejected for being populated.
    """
    from tameru.compress_context import compress_context
    doc = "\n".join((
        "settings:",
        "  max_workers: 8",
        "  primary:",
        "  - name: api",
        "",
        "    timeout_ms: 100",
        "  backup:",
        "  - name: api",
        "    timeout_ms: 200",
    ))
    result = compress_context(doc, "max_workers timeout_ms primary backup", ccr=False, citations=False)
    assert "timeout_ms: 100" in result.compressed_text
    assert "timeout_ms: 200" in result.compressed_text


def test_prose_example_does_not_erase_an_unscoped_setting():
    """An example value under a prose bullet must not evict an earlier bare setting through the exact-match path.

    `  timeout_ms: 100` is unscoped. With two named sections also holding the key, the cross-basename fallback is
    blocked — but the exact-match loop compares the bare row's key directly, so it marked the 100 stale before the
    prose check ran. Prose blocks must be excluded from BOTH loops.
    """
    from tameru.compress_context import compress_context
    doc = "\n".join((
        "  timeout_ms: 100",
        "primary:",
        "  timeout_ms: 700",
        "settings:",
        "  timeout_ms: 300",
        "- example",
        "  timeout_ms: 200",
    ))
    result = compress_context(doc, "timeout_ms primary settings example", ccr=False, citations=False)
    assert "timeout_ms: 100" in result.compressed_text


def test_supersession_stays_linear_on_a_large_unique_key_configuration():
    """Supersession must not rescan the document per assignment.

    The prose-bullet check originally rebuilt a document prefix for every retained assignment, even unique keys with
    no earlier match: 4,000 settings went from 0.09 s to 7.97 s. One forward pass now records prose context by line
    index, so cost stays linear in the document.
    """
    import time
    from tameru import supersession
    blocks = [
        {"id": i, "start": i, "end": i, "text": f"feature_{i:05d} = enabled", "tokens": 5, "score": 1}
        for i in range(4000)
    ]
    started = time.perf_counter()
    supersession.apply_supersession(blocks, set(range(4000)))
    elapsed = time.perf_counter() - started
    assert elapsed < 1.0, f"supersession took {elapsed:.2f}s on 4000 unique settings"


def test_nested_example_does_not_erase_a_live_setting_when_the_bullet_is_not_kept():
    """A populated aligned candidate is a mapping whatever confirms it, so the example cannot become the live value.

    `pool:` already holds `timeout_ms: 100`, then an aligned `- example` follows with its own `timeout_ms: 200`. The
    bullet block itself may be omitted by selection while both assignments survive; the prose scan then cannot see the
    bullet, so the populated-candidate rule has to reject the dash on its own.
    """
    from tameru.compress_context import compress_context
    doc = "\n".join((
        "settings:",
        "  max_workers: 8",
        "  pool:",
        "",
        "    timeout_ms: 100",
        "  - example",
        "",
        "    timeout_ms: 200",
    ))
    result = compress_context(doc, "timeout ms", ccr=False, citations=False)
    assert "timeout_ms: 100" in result.compressed_text


def test_live_reassignment_after_a_fenced_example_still_supersedes():
    """A fenced example must not leave a prose context open for the live document after it.

    The prose scan used a Boolean that stayed set until it saw a parent header, so a live `cache_limit = 200` after a
    fenced example was treated as prose and could not replace the stale `cache_limit = 100`.
    """
    from tameru import supersession
    fence = "`" * 3
    doc = "\n".join(("cache_limit = 100", fence, "settings:", "  timeout_ms: 100", "- example",
                     "  timeout_ms: 200", fence, "cache_limit = 200"))
    lines = doc.split("\n")
    blocks = [{"id": i, "start": i, "end": i, "text": l, "tokens": 5, "score": 1} for i, l in enumerate(lines)]
    kept = supersession.apply_supersession(blocks, {0, len(lines) - 1})
    assert 0 not in kept, "the stale 100 must be dropped"
    assert len(lines) - 1 in kept, "the current 200 must be kept"


def test_live_reassignment_after_a_dedented_example_still_supersedes():
    """A dedent to or above the bullet ends the example, so the live line below it supersedes again."""
    from tameru import supersession
    doc = "\n".join(("cache_limit = 100", "settings:", "  timeout_ms: 100", "- example",
                     "  timeout_ms: 200", "cache_limit = 200"))
    lines = doc.split("\n")
    blocks = [{"id": i, "start": i, "end": i, "text": l, "tokens": 5, "score": 1} for i, l in enumerate(lines)]
    kept = supersession.apply_supersession(blocks, {0, len(lines) - 1})
    assert 0 not in kept, "the stale 100 must be dropped"
    assert len(lines) - 1 in kept, "the current 200 must be kept"


def test_two_multi_item_sibling_lists_keep_their_own_settings():
    """A field under a list ITEM is the item's field, not proof that the owning key holds a mapping.

    `primary:` and `backup:` each own an indentless sequence; each first item carries `retries` and each second item a
    `timeout_ms`. Recording the item field as a mapping field made the next dash pop the owning key, so the later item
    fields fell under the enclosing mapping and the two lists merged — one timeout erased the other when selection
    omitted the earlier items.
    """
    from tameru.compress_context import compress_context
    doc = "\n".join((
        "settings:", "  max_workers: 8",
        "  primary:", "  - name: api", "    retries: 3", "", "  - name: api", "    timeout_ms: 100",
        "  backup:", "  - name: api", "    retries: 3", "", "  - name: api", "    timeout_ms: 200",
    ))
    result = compress_context(doc, "timeout ms", ccr=False, citations=False)
    assert "timeout_ms: 100" in result.compressed_text
    assert "timeout_ms: 200" in result.compressed_text


def test_sibling_example_bullets_all_stay_prose():
    """A second example bullet at the same indent continues the list, so its value is still an example.

    The first bullet popped the populated mapping; a sibling bullet at the same indent must not be re-classified (there is
    no mapping left to pop), and it must not be read as the end of the example either.
    """
    from tameru import supersession
    doc = "\n".join((
        "settings:", "  timeout_ms: 100",
        "- Example for local testing", "  timeout_ms: 200",
        "- Example for CI testing", "  timeout_ms: 300",
    ))
    assert supersession._prose_bullet_lines(doc) == {3, 5}
    from tameru.compress_context import compress_context
    result = compress_context(doc, "timeout_ms Example local CI", ccr=False, citations=False)
    assert "timeout_ms: 100" in result.compressed_text


def test_prose_context_includes_a_scored_bullet_block_selection_omitted():
    """An unkept bullet line still scopes its example rows: selection must not turn them into live reassignments."""
    scored = [
        {"id": 0, "text": "settings:\n  timeout_ms: 100"},
        {"id": 1, "text": "- Example local"},
        {"id": 2, "text": "  timeout_ms: 300"},
    ]
    assert apply_supersession(scored, {0, 2}) == {0, 2}


def test_nested_mapping_inside_an_example_bullet_does_not_end_the_example():
    """A mapping header indented inside the bullet is example content, not a live document branch."""
    from tameru import supersession
    doc = "\n".join((
        "settings:", "  timeout_ms: 100",
        "- Example local", "  extra:", "    nested: 1",
        "- Example CI", "  timeout_ms: 300",
    ))
    assert supersession._prose_bullet_lines(doc) == {4, 6}
    from tameru.compress_context import compress_context
    result = compress_context(doc, "timeout_ms Example local CI nested", ccr=False, citations=False)
    assert "timeout_ms: 100" in result.compressed_text


def test_fence_nested_inside_an_example_bullet_does_not_end_the_example():
    """A Markdown list item can contain a fenced snippet; the bullet's remaining lines are still examples."""
    from tameru import supersession
    fence = "`" * 3
    doc = "\n".join((
        "settings:", "  timeout_ms: 100",
        "- Example for local testing",
        "  " + fence + "sh",
        "  npm run build",
        "  " + fence,
        "  timeout_ms: 200",
    ))
    assert supersession._prose_bullet_lines(doc) == {6}
    from tameru.compress_context import compress_context
    result = compress_context(doc, "timeout_ms Example build", ccr=False, citations=False)
    assert "timeout_ms: 100" in result.compressed_text


def test_two_list_items_keep_their_own_settings_when_the_dashes_are_omitted():
    """The active sequence ITEM is part of the assignment scope.

    `primary:` owns an indentless list; item alpha has `timeout_ms: 100` and item beta has `timeout_ms: 200`. Both
    fields share the parent path and mapping occurrence, so without an item index they looked like one setting redefined,
    and supersession deleted the first when selection kept the two fields but omitted their dash lines.
    """
    from tameru.compress_context import compress_context
    doc = "\n".join((
        "settings:", "  max_workers: 8",
        "  primary:", "  - name: alpha", "", "    timeout_ms: 100",
        "  - name: beta", "", "    timeout_ms: 200",
    ))
    result = compress_context(doc, "timeout_ms max_workers", ccr=False, citations=False)
    assert "timeout_ms: 100" in result.compressed_text
    assert "timeout_ms: 200" in result.compressed_text


def test_reopened_mapping_path_does_not_keep_example_prose_context():
    """Sequence ownership is bound to the heading OCCURRENCE, not just the path.

    A path that first owned a list and later reopens as a mapping must be able to register the new occurrence as
    populated; otherwise an example bullet under it stays accepted and its value replaces the live setting when
    selection omits the bullet.
    """
    from tameru.compress_context import compress_context
    doc = "\n".join((
        "settings:", "  max_workers: 8", "  primary:", "  - name: alpha", "    retries: 3",
        "", "# Later configuration",
        "settings:", "  primary:", "  max_workers: 9", "    timeout_ms: 200",
        "  - Example local", "    timeout_ms: 300",
    ))
    result = compress_context(doc, "timeout_ms max_workers", budget_ratio=0.3, ccr=False, citations=False)
    assert "timeout_ms: 200" in result.compressed_text
