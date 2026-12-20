"""Unit tests for tameru_intent — pure stdlib, no engine required."""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from tameru_intent import enabled, extract_candidates  # noqa: E402
from tameru_intent.extract import MAX_INPUT_CHARS  # noqa: E402


class TestDisabledByDefault(unittest.TestCase):
    def test_disabled_returns_empty(self):
        os.environ.pop("TAMERU_INTENT_EXTRACTOR", None)
        self.assertFalse(enabled())
        self.assertEqual(
            extract_candidates("TODO: write tests"), [])

    def test_env_enables(self):
        os.environ["TAMERU_INTENT_EXTRACTOR"] = "1"
        try:
            self.assertTrue(enabled())
            out = extract_candidates("TODO: write tests")
            self.assertEqual(len(out), 1)
        finally:
            os.environ.pop("TAMERU_INTENT_EXTRACTOR", None)

    def test_explicit_enable_flag(self):
        os.environ.pop("TAMERU_INTENT_EXTRACTOR", None)
        out = extract_candidates("GOAL: ship it", enable=True)
        self.assertEqual(len(out), 1)
        self.assertEqual(
            extract_candidates("GOAL: ship it", enable=False), [])


class TestExtraction(unittest.TestCase):
    def setUp(self):
        os.environ.pop("TAMERU_INTENT_EXTRACTOR", None)

    def test_kinds_and_authority(self):
        text = (
            "TODO: fix the flake\n"
            "GOAL: zero warnings\n"
            "DECISION: use SQLite\n"
            "CONSTRAINT: never log secrets\n"
            "NOTE: deploys are manual\n"
        )
        out = extract_candidates(text, enable=True)
        self.assertEqual(len(out), 1)
        delta = out[0]
        self.assertEqual(delta["schema"], "tameru.state-delta/1")
        self.assertEqual(delta["authority"], "assistant")
        self.assertEqual(delta["branch"], "main")
        kinds = [op["kind"] for op in delta["operations"]]
        self.assertEqual(kinds, ["task", "goal", "decision",
                                 "constraint", "fact"])
        for op in delta["operations"]:
            self.assertEqual(op["op"], "add")
            self.assertTrue(op["target"].startswith("intent-"))
            self.assertRegex(op["payload_digest"], r"^[0-9a-f]{64}$")

    def test_deterministic_ids(self):
        text = "TODO: same thing"
        a = extract_candidates(text, enable=True)[0]
        b = extract_candidates(text, enable=True)[0]
        self.assertEqual(a["delta_id"], b["delta_id"])
        self.assertEqual(
            [o["target"] for o in a["operations"]],
            [o["target"] for o in b["operations"]])

    def test_no_match_returns_empty(self):
        self.assertEqual(
            extract_candidates("just some prose\nno markers", enable=True),
            [])

    def test_input_bounds(self):
        self.assertEqual(extract_candidates(None, enable=True), [])
        self.assertEqual(extract_candidates(123, enable=True), [])
        self.assertEqual(extract_candidates("", enable=True), [])
        self.assertEqual(
            extract_candidates("x" * (MAX_INPUT_CHARS + 1), enable=True), [])

    def test_candidate_cap(self):
        text = "\n".join(f"TODO: item {i}" for i in range(50))
        out = extract_candidates(text, enable=True)
        self.assertEqual(len(out[0]["operations"]), 8)

    def test_output_is_schema_shaped(self):
        out = extract_candidates("DECISION: pick B", enable=True)
        # Round-trip through strict JSON — the dict must be plain data.
        blob = json.dumps(out[0], sort_keys=True)
        self.assertIn('"authority": "assistant"', blob)
        self.assertIn('"schema": "tameru.state-delta/1"', blob)

    def test_lone_surrogate_does_not_void_extraction(self):
        # A lone surrogate in caller text must not raise inside
        # .encode("utf-8") — errors="replace" keeps the extraction alive.
        out = extract_candidates("TODO: fix \ud800 crash", enable=True)
        self.assertEqual(len(out), 1)
        self.assertEqual(len(out[0]["operations"]), 1)
        # Same marker on a clean line still extracts alongside it.
        out = extract_candidates(
            "TODO: fix \ud800 crash\nGOAL: ship it", enable=True)
        self.assertEqual(len(out[0]["operations"]), 2)

    def test_duplicate_marker_lines_emit_target_once(self):
        # Repeated identical marker lines resolve to the same target —
        # the delta must not carry duplicate targets.
        out = extract_candidates(
            "TODO: same thing\nTODO: same thing\nTODO: other", enable=True)
        ops = out[0]["operations"]
        targets = [op["target"] for op in ops]
        self.assertEqual(len(targets), len(set(targets)))
        self.assertEqual(len(ops), 2)


if __name__ == "__main__":
    unittest.main()
