"""Regression tests for run_worker.py Batch-3 hardening.

Worker instances are built via ``__new__`` with only the attributes each
method touches — no engine bundle digest, no ``tameru`` session state.
The secret-screen primitives are the engine's real functions (the engine
is stdlib-only, so importing it here is cheap and exact).
"""
import hashlib
import io
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
ENGINE_SRC = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "..", "src"))
sys.path.insert(0, ENGINE_SRC)

import run_worker  # noqa: E402
from tameru.trust.secrets import (  # noqa: E402
    _env_key_is_sensitive,
    redact_secrets_in,
)
from tameru.trust.trust_lines import contains_secret  # noqa: E402


def make_worker(**attrs):
    w = run_worker.Worker.__new__(run_worker.Worker)
    w._contains_secret = contains_secret
    w._env_key_is_sensitive = _env_key_is_sensitive
    w._redact_secrets_in = redact_secrets_in
    w._decode_raw_json_frame = lambda line: json.loads(line)
    w._encode_raw_json_frame = lambda obj: (
        json.dumps(obj, separators=(",", ":")) + "\n").encode("utf-8")
    w._v4 = None
    w._replay_remaining = 0
    w._replay_budget = None
    w._auth_can_write = False
    w._protocol_error = ValueError
    for k, v in attrs.items():
        setattr(w, k, v)
    return w


def nested(depth: int, leaf):
    v = leaf
    for _ in range(depth):
        v = [v]
    return v


class TestOversizeFrameDrain(unittest.TestCase):
    """An oversized line must be fully drained before the
    ``request_too_large`` reply, or its tail parses as a smuggled
    request frame."""

    def _serve_bytes(self, payload: bytes) -> bytes:
        worker = make_worker()
        stdin = mock.Mock()
        stdin.buffer = io.BytesIO(payload)
        stdout = mock.Mock()
        out_buf = io.BytesIO()
        stdout.buffer = out_buf
        with mock.patch.object(sys, "stdin", stdin), \
                mock.patch.object(sys, "stdout", stdout), \
                mock.patch.object(run_worker, "MAX_FRAME", 64):
            worker.serve()
        return out_buf.getvalue()

    def test_oversize_tail_is_not_a_smuggled_frame(self):
        # One logical line: 66 junk bytes + a valid ping frame + \n.
        # readline(66) returns only the junk prefix; without the drain
        # the ping tail would decode and execute as a real request.
        payload = (b"A" * 66 + b'{"id":"evil","op":"ping"}\n'
                   + b'{"id":"bye","op":"shutdown"}\n')
        out = self._serve_bytes(payload)
        replies = [json.loads(line) for line in out.splitlines() if line]
        self.assertEqual(len(replies), 2)
        self.assertEqual(replies[0]["error"], "request_too_large")
        # The shutdown frame still processes normally afterwards.
        self.assertTrue(replies[1]["ok"])

    def test_oversize_eof_without_newline(self):
        payload = b"B" * 200  # no newline at all — EOF ends the drain
        out = self._serve_bytes(payload)
        replies = [json.loads(line) for line in out.splitlines() if line]
        self.assertEqual(len(replies), 1)
        self.assertEqual(replies[0]["error"], "request_too_large")

    def test_normal_frames_unaffected(self):
        payload = (b'{"id":"a","op":"ping"}\n'
                   b'{"id":"b","op":"shutdown"}\n')
        out = self._serve_bytes(payload)
        replies = [json.loads(line) for line in out.splitlines() if line]
        self.assertEqual(len(replies), 2)
        self.assertTrue(all(r["ok"] for r in replies))


class TestSecretScanHardening(unittest.TestCase):
    def test_depth_beyond_cap_fails_closed(self):
        worker = make_worker()
        # 70 levels of nesting with NO secret content: still True —
        # an unscreenable payload must never pass the gate.
        self.assertTrue(worker._contains_secret_deep(nested(70, "x"), 0))
        # Exactly at the boundary the content itself is judged.
        self.assertFalse(worker._contains_secret_deep(nested(60, "x"), 0))

    def test_dict_keys_are_screened(self):
        worker = make_worker()
        aws_key = "AKIAIOSFODNN7EXAMPLE"
        self.assertTrue(contains_secret(aws_key))
        # Credential material in a JSON KEY (not a value) must trip.
        req = {"op": "import_manifest",
               "bundle": {"records": [{aws_key: "benign"}]}}
        self.assertTrue(worker._has_unredactable_secret(req, "import_manifest"))
        # Same shape with a clean key stays clean.
        req = {"op": "import_manifest",
               "bundle": {"records": [{"record-1": "benign"}]}}
        self.assertFalse(worker._has_unredactable_secret(req, "import_manifest"))

    def test_nfkc_obfuscated_secret_parity(self):
        worker = make_worker()
        # Fullwidth AKIA... — contains_secret sees raw fullwidth (miss),
        # the NFKC probe normalises and hits (parity requirement).
        fullwidth = "ＡＫＩＡＩＯＳＦＯＤＮＮ７ＥＸＡＭＰＬＥ"
        self.assertFalse(contains_secret(fullwidth))
        self.assertTrue(worker._has_secret(fullwidth))
        self.assertTrue(worker._contains_secret_deep(fullwidth, 0))
        # _redact_value must also reach the parity redactor.
        redacted = worker._redact_value(fullwidth)
        self.assertNotEqual(redacted, fullwidth)
        self.assertIn("redacted", redacted)

    def test_innocent_build_id_is_not_a_secret(self):
        worker = make_worker()
        # Regression: the dropped env-entropy clause flagged
        # ``build=<20 digits>`` and broke replay of persisted sessions.
        line = 'event_id: "build=01234567890123456789"'
        self.assertFalse(worker._has_secret(line))
        self.assertFalse(worker._contains_secret_deep(line, 0))
        self.assertEqual(worker._redact_value(line), line)

    def test_sensitive_env_assignment_still_caught(self):
        worker = make_worker()
        line = "API_KEY=01234567890123456789"
        self.assertTrue(worker._has_secret(line))
        self.assertTrue(worker._contains_secret_deep(line, 0))
        redacted = worker._redact_value(line)
        self.assertNotEqual(redacted, line)
        self.assertIn("redacted", redacted)
        self.assertNotIn("01234567890123456789", redacted)

    def test_key_sensitive_letters_only_assignment_caught(self):
        worker = make_worker()
        # Letters-only, 12 chars: too short and too plain for every
        # value shape, but the KEY names a credential — the canonical
        # env-key layer (the missing half of _secret_line_hit) trips.
        line = "DB_PASSWORD=correcthorse"
        self.assertFalse(contains_secret(line))
        self.assertTrue(worker._has_secret(line))
        self.assertTrue(worker._contains_secret_deep(line, 0))
        redacted = worker._redact_value(line)
        self.assertIn("redacted", redacted)
        self.assertNotIn("correcthorse", redacted)

    def test_benign_build_digits_control_stays_clean(self):
        worker = make_worker()
        # The broad _env_is_sensitive entropy clause would flag this;
        # the narrow key layer must not (replay of persisted sessions).
        line = "build=01234567890123456789"
        self.assertFalse(worker._has_secret(line))
        self.assertFalse(worker._contains_secret_deep(line, 0))
        self.assertEqual(worker._redact_value(line), line)

    def test_nfkc_obfuscated_key_assignment_caught(self):
        worker = make_worker()
        # Fullwidth DB_PASSWORD — raw screen misses, NFKC probe
        # normalises to the credential-named key.
        line = "ＤＢ_ＰＡＳＳＷＯＲＤ=correcthorse"
        self.assertFalse(contains_secret(line))
        self.assertTrue(worker._has_secret(line))
        self.assertTrue(worker._contains_secret_deep(line, 0))

    def test_identity_advertises_screen_version(self):
        worker = make_worker(
            _engine_version="eng", _bundle_digest="bd",
            _python_version="3", _unidata_version="u")
        identity = worker._identity()
        self.assertEqual(identity["screen_version"], run_worker._SCREEN_VERSION)

    def test_benign_author_assignment_is_not_a_secret(self):
        worker = make_worker()
        # Regression: ``auth`` inside ``author`` used to trip the key
        # screen, so benign replay text like ``author=alice`` was treated
        # as credential material.
        for line in ("author=alice", "AUTHOR=alice", "git_author=alice"):
            self.assertFalse(worker._has_secret(line))
            self.assertEqual(worker._redact_value(line), line)
        # Credential-named auth keys still trip — including the
        # ``authorization``/``authentication`` family that shares the
        # ``author`` prefix.
        self.assertTrue(worker._has_secret("AUTH=abcdef123456"))
        self.assertTrue(worker._has_secret("OAUTH_TOKEN=abcdef123456"))
        self.assertTrue(worker._has_secret("AUTHORIZATION=Ab3xY9kLm"))
        self.assertTrue(worker._has_secret("AUTHENTICATION=tok12345"))
        # ``authenticated`` names a status, not a credential: the
        # component matcher must not read ``auth`` inside it.
        for line in ("AUTHENTICATED=false", "authenticated=true",
                     "authority=bob", "authorize=yes"):
            self.assertFalse(worker._has_secret(line))
            self.assertEqual(worker._redact_value(line), line)


class TestVerifyPrepareHardening(unittest.TestCase):
    def _cr(self, **over):
        cp = {"checkpoint_id": "cp1", "branch": "main",
              "state_digest": "ab" * 32, "created_seq": 1,
              "record_count": 1, "schema": "tameru.checkpoint/1"}
        canonical = json.dumps(
            cp, sort_keys=True, separators=(",", ":"),
            ensure_ascii=True, allow_nan=False).encode("utf-8")
        cr = {
            "commit_id": "c1",
            "idempotency_key": "k1",
            "scope": {"tenant": "t1", "branch": "main", "session": "s1"},
            "branch": "main",
            "checkpoint": cp,
            "payload_digest": hashlib.sha256(canonical).hexdigest(),
            "lease_epoch": 1,
            "policy_epoch": 1,
        }
        cr.update(over)
        return cr

    def _verify(self, cr):
        worker = make_worker()
        return worker._verify_prepare({"commit_request": cr}, "r1")

    def test_valid_request_still_passes(self):
        reply = self._verify(self._cr())
        self.assertTrue(reply["ok"])
        self.assertTrue(reply["valid"])

    def test_epoch_bounds(self):
        for bad in (0, -1, -99):
            self.assertFalse(self._verify(self._cr(lease_epoch=bad))["valid"],
                             f"lease_epoch {bad}")
        self.assertFalse(self._verify(self._cr(lease_epoch=1.5))["valid"])
        self.assertFalse(self._verify(self._cr(lease_epoch=True))["valid"])
        self.assertFalse(self._verify(self._cr(policy_epoch=-1))["valid"])
        self.assertTrue(self._verify(self._cr(policy_epoch=0))["valid"])

    def test_parent_revision_strict(self):
        for bad in (-1, 1.5, True, "2"):
            self.assertFalse(
                self._verify(self._cr(parent_revision=bad))["valid"],
                f"parent_revision {bad!r}")
        for good in (None, 0, 7):
            self.assertTrue(
                self._verify(self._cr(parent_revision=good))["valid"],
                f"parent_revision {good!r}")

    def test_branch_scope_binding(self):
        cr = self._cr()
        cr["scope"] = {"tenant": "t1", "branch": "dev", "session": "s1"}
        self.assertFalse(self._verify(cr)["valid"])
        cr = self._cr()
        cr["scope"] = {"tenant": "t1", "session": "s1"}  # no branch
        self.assertFalse(self._verify(cr)["valid"])

    def test_nan_checkpoint_fails_closed_not_crash(self):
        cr = self._cr()
        cr["checkpoint"]["record_count"] = float("nan")
        reply = self._verify(cr)
        self.assertTrue(reply["ok"])
        self.assertFalse(reply["valid"])
        self.assertEqual(reply["reason"], "bad_checkpoint")


class TestResetAndCompress(unittest.TestCase):
    def test_reset_clears_auth_can_write(self):
        worker = make_worker()
        worker._auth_can_write = True
        worker._v4 = object()
        worker._reset_process_state = lambda: True
        reply = worker._reset({"session_config": None}, "r1")
        self.assertTrue(reply["ok"])
        self.assertIsNone(worker._v4)
        self.assertFalse(worker._auth_can_write)

    def test_compress_protocol_strict_int(self):
        worker = make_worker()
        seen = []

        def v4_validate(req):
            seen.append("v4")
            raise RuntimeError("v4-path")

        def v3_validate(req):
            seen.append("v3")
            raise RuntimeError("v3-path")

        worker._validate_v4_request = v4_validate
        worker._validate_request = v3_validate
        # protocol: 4 (int) marks v4 even without v4 extra fields.
        with self.assertRaisesRegex(RuntimeError, "v4-path"):
            worker._compress({"protocol": 4, "query": "x"}, "r1")
        self.assertEqual(seen, ["v4"])
        # protocol: 4.0 is a float — must NOT mark v4 (was `== 4` bug).
        seen.clear()
        with self.assertRaisesRegex(RuntimeError, "v3-path"):
            worker._compress({"protocol": 4.0, "query": "x"}, "r1")
        self.assertEqual(seen, ["v3"])
        # protocol: "4" string — also v3.
        seen.clear()
        with self.assertRaisesRegex(RuntimeError, "v3-path"):
            worker._compress({"protocol": "4", "query": "x"}, "r1")
        self.assertEqual(seen, ["v3"])


class TestReplayCount(unittest.TestCase):
    """``reset.replay_count`` bounds how many replayable session ops
    re-run durable history: they re-pin evidence and receipts but skip
    the live wire-fit reply cap — pre-upgrade oversized steps must
    still reproduce."""

    def _cfg(self):
        return {
            "tenant": "t1", "branch": "main", "session_id": "sess-r",
            "principal": "alice",
            "rights": ["read", "blob_write", "commit", "lease",
                       "journal", "restore", "write"],
            "epoch": 1,
            "policy": {"strategy": "extract", "budget_tokens": 2_000_000,
                       "pin_count": 0, "policy_epoch": 1,
                       "workspace_fingerprint": ""},
        }

    def _step_req(self, req_id):
        return {"id": req_id, "op": "step", "protocol": 4,
                "event_kind": "optional", "cache_state": "unknown",
                "lossy_compress": True,
                "original_input": "\U0001f600" * 174_000,
                "query": "x"}

    def test_replay_step_bypasses_wire_cap_then_live_refused(self):
        worker = run_worker.Worker(ENGINE_SRC)
        reply = worker._reset(
            {"session_config": self._cfg(), "replay_count": 1}, "r0")
        self.assertTrue(reply["ok"], reply)
        self.assertEqual(worker._replay_remaining, 1)
        # the historical oversized step replays: evidence pinned and
        # receipted, but no projection serialization and no replay frame
        reply = worker.handle(self._step_req("s1"))
        self.assertTrue(reply["ok"], reply)
        self.assertNotIn("projection", reply)
        self.assertNotIn("_replay_frame", reply)
        self.assertNotIn("handle", reply)
        self.assertEqual(worker._replay_remaining, 0)
        session = worker._v4._session
        pins_after_replay = len(session._blob_refs)
        self.assertGreaterEqual(pins_after_replay, 1)
        receipts = worker.handle({"id": "rc", "op": "receipts",
                                  "protocol": 4})
        self.assertTrue(receipts["ok"], receipts)
        self.assertTrue(receipts["receipts"])
        # the IDENTICAL step as live traffic hits the wire cap
        live = worker.handle(self._step_req("s2"))
        self.assertFalse(live["ok"])
        self.assertEqual(live["error"], "projection_too_large")
        self.assertEqual(len(session._blob_refs), pins_after_replay)

    def test_reset_clears_residual_and_rejects_bad_counts(self):
        worker = run_worker.Worker(ENGINE_SRC)
        cfg = self._cfg()
        worker._reset({"session_config": cfg, "replay_count": 2}, "r0")
        self.assertEqual(worker._replay_remaining, 2)
        # a reset without replay_count zeroes any residual count
        worker._reset({"session_config": cfg}, "r1")
        self.assertEqual(worker._replay_remaining, 0)
        for bad in (-1, 1.5, True, "2"):
            reply = worker._reset(
                {"session_config": cfg, "replay_count": bad}, "r2")
            self.assertFalse(reply["ok"], bad)
            self.assertEqual(reply["error"], "invalid_request")
            self.assertEqual(worker._replay_remaining, 0)

    def test_replay_step_wire_field_rejected(self):
        worker = run_worker.Worker(ENGINE_SRC)
        worker._reset({"session_config": self._cfg()}, "r0")
        reply = worker.handle({
            "id": "s", "op": "step", "protocol": 4,
            "event_kind": "optional", "cache_state": "unknown",
            "replay_step": True})
        self.assertFalse(reply["ok"])
        self.assertEqual(reply["error"], "unknown_field")

    def test_replay_budget_follows_recorded_commit_budget(self):
        """A logged lossy step re-runs under the budget its op was
        committed with — carried on ``set_auth`` — not the deployment's
        current (tighter) live budget."""
        worker = run_worker.Worker(ENGINE_SRC)
        cfg = self._cfg()
        cfg["policy"]["budget_tokens"] = 1  # live budget
        worker._reset({"session_config": cfg, "replay_count": 2}, "r0")
        auth_req = {
            "principal": "alice", "rights": cfg["rights"], "epoch": 1,
            "branch": "main", "tenant": "t1", "budget_tokens": 10000}
        reply = worker._set_auth(auth_req, "a1")
        self.assertTrue(reply["ok"], reply)
        session = worker._v4._session
        step = {"id": "s1", "op": "step", "protocol": 4,
                "event_kind": "optional", "cache_state": "unknown",
                "lossy_compress": True,
                "original_input": "compress me please " * 50,
                "query": "compress"}
        # first replayed op runs under the recorded 10000 budget: the
        # input fits, pins evidence, and the live policy is untouched
        reply = worker.handle(step)
        self.assertTrue(reply["ok"], reply)
        self.assertNotIn("projection", reply)
        self.assertNotIn("handle", reply)
        self.assertGreaterEqual(len(session._blob_refs), 1)
        self.assertEqual(session.policy.budget_tokens, 1)
        # second replayed op recorded under budget 1: the SAME input now
        # genuinely exceeds it and must reject — proving the swap ran
        worker._set_auth({**auth_req, "budget_tokens": 1}, "a2")
        reply = worker.handle({**step, "id": "s2"})
        self.assertTrue(reply["ok"], reply)
        self.assertEqual(reply["reject_reason"], "budget_exceeded")
        self.assertNotIn("handle", reply)
        # malformed budgets are refused before any side effect
        for bad in (True, -1, "1"):
            reply = worker._set_auth(
                {**auth_req, "budget_tokens": bad}, "a3")
            self.assertFalse(reply["ok"], bad)
            self.assertEqual(reply["error"], "invalid_request")
        self.assertEqual(worker._replay_budget, 1)


class TestIngestAuthority(unittest.TestCase):
    """``ingest_authority`` is an operator-granted ceiling carried on
    ``session_config``/``set_auth`` — never settable from a client body —
    capping the authority wire ingest content may claim."""

    def _cfg(self, **over):
        cfg = {
            "tenant": "t1", "branch": "main", "session_id": "sess-ia",
            "principal": "alice",
            "rights": ["read", "blob_write", "commit", "lease",
                       "journal", "restore", "write"],
            "epoch": 1,
            "policy": {"strategy": "extract", "budget_tokens": 200_000,
                       "pin_count": 0, "policy_epoch": 1,
                       "workspace_fingerprint": ""},
        }
        cfg.update(over)
        return cfg

    def _ingest(self, worker, req_id, role, text="payload"):
        return worker.handle({
            "id": req_id, "op": "ingest", "protocol": 4,
            "event_id": req_id, "role": role, "text": text,
            "kind": "fact"})

    def _records(self, worker):
        return {r.record_id: r
                for r in worker._v4._session.state().records}

    def test_parse_session_config_ingest_authority(self):
        for good in ("observation", "assistant", "user"):
            parsed = run_worker._parse_session_config(
                self._cfg(ingest_authority=good))
            self.assertIsNotNone(parsed, good)
            self.assertEqual(parsed["ingest_authority"], good)
        # absent defaults to the observation ceiling
        parsed = run_worker._parse_session_config(self._cfg())
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["ingest_authority"], "observation")
        # everything else is invalid — the ceiling can never reach
        # system/developer or an unknown spelling
        for bad in ("system", "developer", "tool", "observation_untrusted",
                    "USER", "", 1, None, True):
            self.assertIsNone(
                run_worker._parse_session_config(
                    self._cfg(ingest_authority=bad)), bad)

    def test_session_config_ceiling_bounds_wire_roles(self):
        worker = run_worker.Worker(ENGINE_SRC)
        reply = worker._reset(
            {"session_config": self._cfg(ingest_authority="user")}, "r0")
        self.assertTrue(reply["ok"], reply)
        for role in ("user", "assistant", "tool", "system"):
            r = self._ingest(worker, f"e-{role}", role)
            self.assertTrue(r["ok"], r)
        records = self._records(worker)
        self.assertEqual(records["e-user"].authority, "user")
        self.assertEqual(records["e-assistant"].authority, "assistant")
        self.assertEqual(records["e-tool"].authority, "tool")
        # a stronger-claimed role is capped by the user ceiling
        self.assertEqual(records["e-system"].authority, "user")

    def test_default_ceiling_is_observation(self):
        worker = run_worker.Worker(ENGINE_SRC)
        reply = worker._reset({"session_config": self._cfg()}, "r0")
        self.assertTrue(reply["ok"], reply)
        r = self._ingest(worker, "e1", "user")
        self.assertTrue(r["ok"], r)
        self.assertEqual(self._records(worker)["e1"].authority,
                         "observation")

    def test_set_auth_rebinds_ingest_ceiling(self):
        worker = run_worker.Worker(ENGINE_SRC)
        cfg = self._cfg(ingest_authority="user")
        reply = worker._reset({"session_config": cfg}, "r0")
        self.assertTrue(reply["ok"], reply)
        auth_req = {
            "principal": "alice", "rights": cfg["rights"], "epoch": 1,
            "branch": "main", "tenant": "t1",
            "ingest_authority": "observation"}
        reply = worker._set_auth(auth_req, "a1")
        self.assertTrue(reply["ok"], reply)
        r = self._ingest(worker, "e1", "user")
        self.assertTrue(r["ok"], r)
        self.assertEqual(self._records(worker)["e1"].authority,
                         "observation")
        # an absent ceiling also means observation
        worker._set_auth(
            {k: v for k, v in auth_req.items()
             if k != "ingest_authority"}, "a2")
        r = self._ingest(worker, "e2", "user")
        self.assertTrue(r["ok"], r)
        self.assertEqual(self._records(worker)["e2"].authority,
                         "observation")
        # invalid ceilings are refused before any side effect
        for bad in ("system", "developer", "tool", "", 1, None):
            reply = worker._set_auth(
                {**auth_req, "ingest_authority": bad}, "a3")
            self.assertFalse(reply["ok"], bad)
            self.assertEqual(reply["error"], "invalid_request")


class TestSurrogateReplayFrame(unittest.TestCase):
    """A durable replay frame may carry lone-surrogate escapes:
    ``_encode_replay_frame`` keeps them as ``\\uXXXX``, the raw-frame
    decoder restores them, and the engine's payload cleaning commits
    the identical U+FFFD text on live and replay — never an
    ``internal_error``, never a divergent state digest."""

    def _cfg(self):
        return {
            "tenant": "t1", "branch": "main", "session_id": "sess-sur",
            "principal": "alice",
            "rights": ["read", "blob_write", "commit", "lease",
                       "journal", "restore", "write"],
            "epoch": 1,
            "policy": {"strategy": "extract", "budget_tokens": 200_000,
                       "pin_count": 0, "policy_epoch": 1,
                       "workspace_fingerprint": ""},
        }

    def test_replay_frame_with_surrogate_round_trips(self):
        worker = run_worker.Worker(ENGINE_SRC)
        cfg = self._cfg()
        reply = worker._reset({"session_config": cfg}, "r0")
        self.assertTrue(reply["ok"], reply)
        req = {"id": "e1", "op": "ingest", "protocol": 4,
               "event_id": "e1", "role": "user", "kind": "fact",
               "text": "payload \ud800 tail"}
        reply = worker.handle(req)
        self.assertTrue(reply["ok"], reply)
        self.assertTrue(reply["committed"])
        frame = reply.get("_replay_frame")
        self.assertIsInstance(frame, str)
        self.assertIn("\\ud800", frame)
        # the service plane stores `frame` and replays it verbatim on a
        # fresh worker: decode restores the surrogate, the engine cleans
        # it to U+FFFD and commits the identical state
        worker2 = run_worker.Worker(ENGINE_SRC)
        reply2 = worker2._reset(
            {"session_config": cfg, "replay_count": 1}, "r0")
        self.assertTrue(reply2["ok"], reply2)
        decoded = worker2._decode_raw_json_frame(frame.encode("utf-8"))
        self.assertEqual(decoded["text"], "payload \ud800 tail")
        replayed = worker2.handle(decoded)
        self.assertTrue(replayed["ok"], replayed)
        self.assertTrue(replayed["committed"])
        self.assertEqual(replayed["state_digest"], reply["state_digest"])
        self.assertEqual(replayed["revision"], reply["revision"])
        self.assertEqual(worker2._replay_remaining, 0)


if __name__ == "__main__":
    unittest.main()
