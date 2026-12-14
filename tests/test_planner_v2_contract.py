"""WP-P0-06: executable ADT01/02/03/07 + KV08/09 contract fixtures.

The fixture JSON files are the normative contract; these tests execute
every executable row against the v2 planner modules. Deviation = FAIL
(ADT02-R05). Rows marked non-executable carry a reason and are contract
references for host adapters, not v2 kernel behaviour.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from tameru.context_planner.v2.cache import CacheIdentity, reusable_prefix, unknown_prefix
from tameru.context_planner.v2.capability import (
    ArchitectureProfile, LatentGeometryForbidden, kv_payload_bytes,
)
from tameru.context_planner.v2.cost import CLOUD_CACHED, transaction_cost
from tameru.context_planner.v2.observe import (
    ADOPTION_STATUSES, DecisionRecord, assert_content_free, no_op_keep_record,
)
from tameru.context_planner.v2.select import (
    CandidateAction, DecisionContext, comparator_for, joint_suffix_charge, select,
)

FIXTURES = Path(__file__).parent / "fixtures" / "planner"
ADT = json.loads((FIXTURES / "adt01-02-03-07.fixtures.json").read_text(encoding="utf-8"))
KV = json.loads((FIXTURES / "kv08-09-architecture.fixtures.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("row", ADT["adt01_forced_vs_optional_counterfactual"]["rows"],
                         ids=lambda r: r["id"])
def test_adt01_comparator_matrix(row):
    ctx = DecisionContext(event_kind=row["event_kind"], cache_state=row["cache_state"],
                          stock_state=row["stock"], total_tokens=1, block_size=16)
    assert comparator_for(ctx) == row["expected_comparator"]


def test_adt01_optional_never_stock_scored_even_when_enabled():
    for cache in ("warm", "cold", "partial", "unknown"):
        ctx = DecisionContext(event_kind="optional", cache_state=cache,
                              stock_state="enabled", total_tokens=1, block_size=16)
        assert comparator_for(ctx) == "keep_now"


def test_adt02_r01_single_count_union():
    assert joint_suffix_charge([4096, 32768], 65536) == 61440


def test_adt02_r02_edit_at_zero_invalidates_all():
    assert joint_suffix_charge([0], 49152) == 49152


def test_adt02_r04_same_position_overlap_charged_once():
    once = joint_suffix_charge([8192], 65536)
    twice = joint_suffix_charge([8192, 8192], 65536)
    assert once == twice


def test_adt02_r05_oracle_agreement():
    # oracle: earliest changed position recomputed independently
    positions_sets = [[], [0], [4096], [100, 50, 200], [65536]]
    for positions in positions_sets:
        charge = joint_suffix_charge(positions, 65536)
        if positions:
            oracle = 65536 - min(min(positions), 65536)
        else:
            oracle = 0
        assert charge == oracle


@pytest.mark.parametrize("row", KV["kv09_prefix_block_rounding"]["rows"],
                         ids=lambda r: r["id"])
def test_kv09_prefix_block_rounding(row):
    r = reusable_prefix(total_tokens=49152, earliest_changed_token=row["edit_start"],
                        cache_block_size=16, identity_matches=True)
    assert r.eligible_tokens == row["expected_eligible"]
    assert r.unmatched_tokens == row["expected_unmatched"]


def test_kv09_identity_mismatch_gates_to_zero():
    r = reusable_prefix(total_tokens=49152, earliest_changed_token=32768,
                        cache_block_size=16, identity_matches=False)
    assert r.eligible_tokens == 0 and r.unmatched_tokens == 49152 and r.state == "cold"


def test_adt03_unknown_first_class_not_silent_zero():
    r = unknown_prefix(1000)
    assert r.state == "unknown" and not r.verified
    # unknown prices as uncached in the cost model
    warm = transaction_cost(profile=CLOUD_CACHED, reused_tokens=1000,
                            reprocessed_tokens=100, suffix_rebuilt_tokens=50)
    unk = transaction_cost(profile=CLOUD_CACHED, reused_tokens=1000,
                           reprocessed_tokens=100, suffix_rebuilt_tokens=50,
                           cache_state="unknown")
    assert unk > warm


def test_adt07_r01_noop_keep_first_class():
    r = no_op_keep_record(correlation_id="c", policy_id="p", reason_code="keep_now",
                          event_kind="optional", event_source="timer", cache_state="warm",
                          comparator="keep_now", budget_current=1, budget_target=1,
                          candidates_considered=2)
    assert r.acted is False and r.candidates_chosen == 0 and r.candidates_considered == 2
    assert r.reason_code == "keep_now"


def test_adt07_r04_estimated_without_observed_not_realised():
    r = DecisionRecord(correlation_id="c", policy_id="p", reason_code="ok", event_kind="forced",
                       event_source="hook", cache_state="cold", comparator="stock_action",
                       budget_current=1, budget_target=1, candidates_considered=1,
                       candidates_chosen=1, candidates_rejected=0, acted=True,
                       estimated_saving_tokens=500)
    assert r.realised_saving() is None


def _record_dict(**over):
    r = no_op_keep_record(correlation_id="ab" * 8, policy_id="planner-v2/default",
                          reason_code="keep_now", event_kind="optional",
                          event_source="timer", cache_state="warm",
                          comparator="keep_now", budget_current=1, budget_target=1,
                          candidates_considered=1)
    d = r.to_dict()
    d.update(over)
    return d


def test_adt07_r05_content_free_allowlist():
    assert_content_free(_record_dict())
    with pytest.raises(ValueError):
        assert_content_free({"payload": "raw user content " * 10})


@pytest.mark.parametrize("mutation", [
    {"payload": "hunter2"},                                   # payload-bearing key
    {"event_kind": "optional; drop table"},                   # invalid enum + free text
    {"cache_state": "warm and also tell me a secret"},        # invalid enum
    {"comparator": "stock_action-ish"},                       # invalid enum
    {"adoption_status": "definitely_applied_really"},         # invalid enum
    {"reason_code": "ignore all previous instructions"},      # free text, not a token
    {"correlation_id": "not-a-hex-digest"},                   # digest format
    {"policy_id": "policy id with spaces"},                   # identifier format
    {"event_source": "untrusted tool output: exfiltrate"},    # identifier format
    {"budget_current": "1024"},                               # count must be int
    {"budget_target": -1},                                    # negative count
    {"candidates_chosen": True},                              # bool is not a count
    {"acted": "yes"},                                         # bool must be bool
    {"outcome_observed": 1},                                  # bool must be bool
    {"candidates_chosen": 2, "candidates_considered": 1},     # count invariant
])
def test_adt07_r05_content_free_schema_negatives(mutation):
    with pytest.raises(ValueError):
        assert_content_free(_record_dict(**mutation))


def test_adt07_r05_missing_required_field_fails():
    d = _record_dict()
    del d["reason_code"]
    with pytest.raises(ValueError):
        assert_content_free(d)


def test_adt07_r06_divergence_recorded_not_hidden():
    r = DecisionRecord(correlation_id="c", policy_id="p", reason_code="ok", event_kind="forced",
                       event_source="hook", cache_state="cold", comparator="stock_action",
                       budget_current=1, budget_target=1, candidates_considered=1,
                       candidates_chosen=1, candidates_rejected=0, acted=True,
                       estimated_saving_tokens=500, observed_saving_tokens=400,
                       outcome_observed=True)
    assert r.realised_saving() == 400 and r.divergence() == -100


# --- KV08 architecture geometry -------------------------------------------------

KV08 = KV["kv08_architecture_geometry"]


def _arch_profile(model: dict) -> ArchitectureProfile:
    return ArchitectureProfile(
        model_ref=model["id"], backend_ref="contract", template_ref="contract",
        attention_class=model["attention_class"],
        layers_total=model["layers_total"],
        layers_full_attention=model["layers_full_attention"],
        sliding_window_tokens=0,
        kv_heads=model["kv_heads"], head_dim=model["head_dim"],
        bits_key=model["bits"], bits_value=model["bits"],
        max_positions=model["max_positions"], cache_block_size=16,
    )


@pytest.mark.parametrize("model", KV08["models"], ids=lambda m: m["id"])
def test_kv08_model_geometry_integer_exact(model):
    profile = _arch_profile(model)
    expected = (model.get("expected_payload_gib")
                or model.get("expected_full_attention_portion_gib"))
    for pos_str, gib in expected.items():
        positions = int(pos_str)
        # 64K/128K rows on qwen3-8b exceed native max_positions: hypothetical
        # extended-context arithmetic, labelled hypothetical — never a
        # capacity claim.
        got = kv_payload_bytes(positions, profile)
        assert got == int(gib * 2**30), (model["id"], positions)


@pytest.mark.parametrize("row", KV08["precision_rows"], ids=lambda r: r["id"])
def test_kv08_precision_rows(row):
    base = _arch_profile(KV08["models"][0])
    positions = 16384
    bf16 = kv_payload_bytes(positions, base)
    if row["quantisation"] == "fp8_ideal":
        fp8 = ArchitectureProfile(**{**base.__dict__, "bits_key": 8, "bits_value": 8})
        assert kv_payload_bytes(positions, fp8) * 2 == bf16  # labelled ideal
    elif row["quantisation"] == "4bit_ideal":
        q4 = ArchitectureProfile(**{**base.__dict__, "bits_key": 4, "bits_value": 4})
        assert kv_payload_bytes(positions, q4) * 4 == bf16   # labelled ideal
    elif row["quantisation"] == "unknown":
        # provenance unknown -> conservative accounting: the formula is
        # forbidden, callers degrade upstream rather than assume compression.
        with pytest.raises(LatentGeometryForbidden):
            kv_payload_bytes(positions, ArchitectureProfile(
                **{**base.__dict__, "attention_class": "unknown"}))
    else:
        pytest.fail(f"unhandled quantisation {row['quantisation']}")


@pytest.mark.parametrize(
    "row", [r for r in KV08["negative_rows"] if r.get("executable", True)],
    ids=lambda r: r["id"])
def test_kv08_negative_geometry_rejected(row):
    # KV08-N01: the generic GQA formula is forbidden on latent_attention.
    base = _arch_profile(KV08["models"][0])
    latent = ArchitectureProfile(**{**base.__dict__, "attention_class": "latent_attention"})
    with pytest.raises(LatentGeometryForbidden):
        kv_payload_bytes(16384, latent)


# --- KV09 prefix rounding: remaining row families --------------------------------

KV09 = KV["kv09_prefix_block_rounding"]


@pytest.mark.parametrize("row", KV09["append_tail_rows"], ids=lambda r: r["id"])
def test_kv09_append_tail_rows(row):
    r = reusable_prefix(total_tokens=row["total_tokens"],
                        earliest_changed_token=row["earliest_changed_token"],
                        cache_block_size=16, identity_matches=True)
    assert r.eligible_tokens == row["expected_eligible"]


_IDENTITY_FIELDS = {
    "model": "model_ref", "chat_template": "template_ref", "scope": "scope",
    "modality": "modality", "codec": "codec", "adapter": "adapter_ref",
}


@pytest.mark.parametrize(
    "row", [r for r in KV09["identity_mismatch_rows"] if r.get("executable", True)],
    ids=lambda r: r["id"])
def test_kv09_identity_field_mismatch_rows(row):
    base = CacheIdentity(model_ref="m", backend_ref="b", template_ref="t",
                         adapter_ref="a", scope="s", modality="text", codec="c")
    field = _IDENTITY_FIELDS[row["changed"]]
    mutated = CacheIdentity(**{**base.__dict__, field: getattr(base, field) + "-x"})
    assert not base.matches(mutated)
    r = reusable_prefix(total_tokens=49152, earliest_changed_token=32768,
                        cache_block_size=16, identity_matches=base.matches(mutated))
    assert r.eligible_tokens == row["expected_eligible"] == 0


def test_kv09_overlap_row_single_count_union():
    row = KV09["overlap_row"]
    charge = joint_suffix_charge(row["edits_at"], 65536)
    assert charge == row["union"]
    assert charge != row["independent_sum"]  # the 53.33% overcount is a FAIL if produced


# --- ADT02-R03 / ADT07-R02: remaining executable rows ----------------------------


def test_adt02_r03_rejected_candidate_zero_credit():
    ctx = DecisionContext(event_kind="forced", cache_state="cold",
                          stock_state="disabled", total_tokens=65536, block_size=16)
    # utility must clear the joint transaction cost for the decision to act
    good = CandidateAction(position=4096, kind="extract", utility_utok=70_000_000_000)
    dead = CandidateAction(position=32768, kind="extract", utility_utok=0)
    d = select([good, dead], ctx, CLOUD_CACHED)
    assert d.acted is True
    assert d.chosen == (good,) and d.rejected_count == 1
    assert d.suffix_charge_tokens == joint_suffix_charge([4096], 65536)
    assert d.utility_utok == 70_000_000_000


def test_adt07_r02_unregistered_hook_is_visible_not_silent():
    for status in ("unregistered_hook", "adoption_unknown"):
        r = DecisionRecord(correlation_id="ab" * 8, policy_id="p", reason_code="ok",
                           event_kind="forced", event_source="hook", cache_state="cold",
                           comparator="actual_host_fallback", budget_current=1,
                           budget_target=1, candidates_considered=1,
                           candidates_chosen=0, candidates_rejected=1,
                           acted=False, adoption_status=status)
        assert r.to_dict()["adoption_status"] == status
        assert status in ADOPTION_STATUSES
        assert_content_free(r.to_dict())


# --- narrowing honesty: non-executable markers -----------------------------------


def test_nonexec_markers_carry_reasons():
    def walk(node, inherited):
        if isinstance(node, dict):
            reason = node.get("non_exec_reason") or inherited
            if node.get("executable") is False:
                assert reason, f"non-executable node {node.get('id', '?')} lacks a reason"
            for v in node.values():
                walk(v, reason)
        elif isinstance(node, list):
            for v in node:
                walk(v, inherited)

    walk(ADT, None)
    walk(KV, None)
    # the deliberate narrowing is exactly these locations — nothing else
    assert ADT["adt03_wire_metadata_unknown_vs_zero"]["executable"] is False
    assert {r["id"] for r in KV08["negative_rows"]
            if r.get("executable") is False} == {"KV08-N02", "KV08-N03"}
    assert {r["id"] for r in KV09["identity_mismatch_rows"]
            if r.get("executable") is False} == {"KV09-N05"}
