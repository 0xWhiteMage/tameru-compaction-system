"""CI-safe offline contract tests for Wave 3 GPU harness helpers (zero ML/GPU dependencies)."""
from __future__ import annotations

import sys
from pathlib import Path

_BENCH = Path(__file__).resolve().parents[1] / "benchmarks" / "live_gpu_wave3"
if str(_BENCH) not in sys.path:
    sys.path.insert(0, str(_BENCH))

from run_wave3_gpu import (  # noqa: E402
    SUPERSESSION_CASES,
    build_hybrid_tasks,
    local_search_lines,
    match_value,
    parse_hybrid_action,
    render_supersession_arm,
)


def test_wave3_match_and_supersession_layout_contracts() -> None:
    assert match_value("9443", "9443", "8080") == (True, False)
    assert match_value("8080", "9443", "8080") == (False, True)
    assert match_value("no", "no", "yes") == (True, False)

    c0 = SUPERSESSION_CASES[0]
    in_c = render_supersession_arm(c0, "invalid_in_C")
    in_d = render_supersession_arm(c0, "invalid_in_D")
    act = render_supersession_arm(c0, "active_only_C")
    assert "C:INVALID listen_port=8080" in in_c
    assert "D:INVALID listen_port=8080" in in_d
    assert "C:INVALID" not in in_d
    assert "INVALID" not in act


def test_wave3_hybrid_action_parser_and_local_search() -> None:
    assert parse_hybrid_action("SEARCH: target_board build") == {"kind": "search", "value": "target_board build"}
    assert parse_hybrid_action("ANSWER: revC_cortex_m7") == {"kind": "answer", "value": "revC_cortex_m7"}

    tasks = build_hybrid_tasks()
    hop_tasks = [t for t in tasks if t["needs_hop"]]
    assert len(hop_tasks) == 3
    for t in hop_tasks:
        # Must NOT leak omitted answer in seed, and local_search_lines MUST find it in raw
        assert t["expected"] not in t["seed"]
        hits = local_search_lines(t["raw"], t["q"])
        assert t["expected"] in hits
