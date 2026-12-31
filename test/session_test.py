"""Check guest-only session state with a disposable host test directory."""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

TASKS = Path(__file__).resolve().parents[1] / "backend"
namespace = {}
exec("\n".join((TASKS / name).read_text() for name in ("tree.py", "tasks.py")), namespace)

BOOT = "11111111-2222-3333-4444-555555555555"
OTHER_BOOT = "11111111-2222-3333-4444-555555555556"
ID = "0123456789abcdef0123456789abcdef"
OTHER_ID = "0123456789abcdef0123456789abcdea"
HEADER = {"type": "session", "version": 3, "id": "fixture", "cwd": "/tmp/guest-only"}
HISTORY = "".join(json.dumps(item) + "\n" for item in (
    HEADER, {"type": "message", "message": {"role": "user", "content": "private fixture"}},
))


def request(turn, conversation=ID, boot=BOOT, **task):
    fields = {"conversation": conversation, "turn": turn, "mode": "offline"}
    return {"op": "agent", "task": {**fields, **task}, "boot": boot}


class ConversationTest(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name).resolve() / "sessions"
        self.namespace = namespace

    def run_turn(self, turn, req=None):
        with self.namespace["agent_turn"](req or request(turn), self.root) as data:
            self.assertEqual(data["turn"], turn)
            prior = data["history"]
            data["next"] = HISTORY
        return prior

    def inspect(self, name=ID):
        with self.namespace["session_store"](self.root) as fd:
            return self.namespace["session_record"](fd, name)

    def test_readiness_requires_session_support_in_both_runners(self):
        runners = [self.root.parent / name for name in ("offline.mjs", "provider.mjs")]
        runners[0].write_bytes(b"process.env.ROAM_PI_SESSION_DIR")
        runners[1].write_bytes(b"old provisioned runner")
        ready = self.namespace["runners_support_sessions"]
        self.assertFalse(ready(runners))
        runners[1].write_bytes(b"ROAM_PI_SESSION_DIR")
        self.assertTrue(ready(runners))
        with runners[0].open("ab") as file:
            file.truncate(8 * 1024 * 1024 + 1)
        self.assertFalse(ready(runners))

    def test_exact_next_turn_and_guest_owned_history(self):
        self.assertIsNone(self.run_turn(1))
        self.assertEqual(self.inspect()["phase"], "ready")
        self.assertEqual(self.run_turn(2), HISTORY)
        self.assertEqual(self.inspect()["turn"], 2)
        self.assertEqual(self.root.stat().st_mode & 0o777, 0o700)
        self.assertEqual((self.root / ID).stat().st_mode & 0o777, 0o600)

    def test_cross_conversation_stale_replay_and_order(self):
        self.run_turn(1)
        for candidate in (request(1), request(3), request(2, conversation=OTHER_ID), request(2, boot=OTHER_BOOT)):
            with self.subTest(candidate=candidate), self.assertRaises(ValueError):
                self.run_turn(candidate["task"]["turn"], candidate)

    def test_provider_and_model_are_bound(self):
        ai = dict(mode="provider", provider="openai", model="gpt-example")
        self.run_turn(1, request(1, **ai))
        with self.assertRaises(ValueError):
            self.run_turn(2, request(2, **{**ai, "model": "different"}))
        with self.assertRaises(ValueError):
            self.run_turn(2, request(2))
        self.assertEqual(self.run_turn(2, request(2, **ai)), HISTORY)

    def test_forget_wipes_transcript_and_preserves_replay_guard(self):
        self.run_turn(1)
        req = dict(op="forget", task={"conversation": ID}, boot=BOOT)
        self.assertEqual(self.namespace["forget_conversation"](req, self.root), {"forgotten": True})
        self.assertNotIn("private fixture", (self.root / ID).read_text())
        self.assertEqual(self.inspect()["phase"], "forgotten")
        self.assertEqual(self.namespace["forget_conversation"](req, self.root), {"forgotten": True})
        for turn in (1, 2):
            with self.assertRaises(ValueError):
                self.run_turn(turn)

    def test_failed_turn_consumes_history_and_id(self):
        self.run_turn(1)
        with self.assertRaises(TimeoutError):
            with self.namespace["agent_turn"](request(2), self.root) as context:
                self.assertEqual(context["history"], HISTORY)
                self.assertNotIn("private fixture", (self.root / ID).read_text())
                raise TimeoutError
        self.assertEqual(self.inspect()["phase"], "forgotten")
        self.assertIsNone(self.inspect()["jsonl"])
        for turn in (2, 3):
            with self.assertRaises(ValueError):
                self.run_turn(turn)

    def test_unsuccessful_result_without_exception_is_forgotten(self):
        with self.namespace["agent_turn"](request(1), self.root):
            pass
        self.assertEqual(self.inspect()["phase"], "forgotten")

    def test_expiration_scrubs_the_previous_turn(self):
        self.run_turn(1)
        with patch("time.monotonic", return_value=self.inspect()["expires"]):
            with self.assertRaises(ValueError):
                self.run_turn(2)
        self.assertEqual(self.inspect()["phase"], "forgotten")
        self.assertIsNone(self.inspect()["jsonl"])

    def test_tampering_links_and_store_permissions(self):
        self.run_turn(1)
        (self.root / ID).rename(self.root.parent / "original")
        (self.root / ID).symlink_to(self.root.parent / "original")
        with self.assertRaises(ValueError):
            self.run_turn(2)
        (self.root / ID).unlink()
        os.link(self.root.parent / "original", self.root / ID)
        with self.assertRaises(ValueError):
            self.run_turn(2)
        (self.root / ID).unlink()
        self.root.chmod(0o755)
        with self.assertRaises(ValueError):
            self.run_turn(1)

    def test_rejects_malformed_oversized_or_sensitive_transcript(self):
        validate = self.namespace["validate_session"]
        with patch.dict(os.environ, {"OPENAI_API_KEY": "fake-proxy-key-to-refuse"}):
            for value in (
                HISTORY[:-1], "[]\n", HISTORY + '[]\n', HISTORY + json.dumps(HEADER) + "\n",
                HISTORY.replace("private fixture", "fake-proxy-key-to-refuse"),
                HISTORY.replace("private fixture", "ai_cap_" + "a" * 48),
                HISTORY + "x" * self.namespace["SESSION_LIMIT"],
            ):
                with self.subTest(size=len(value)), self.assertRaises(ValueError):
                    validate(value)

    def test_no_guest_runtime_operations_needed_for_oneshot(self):
        with self.namespace["agent_turn"](dict(op="agent", task={"mode":"offline"}), self.root) as value:
            self.assertIsNone(value)
        self.assertFalse(self.root.exists())

    def test_job_does_not_export_session_payload(self):
        root = self.root
        raw_turn = self.namespace["agent_turn"]

        @contextmanager
        def use_scratch(req):
            with raw_turn(req, root) as scope:
                yield scope

        def fake_isolated(files, argv, env, stdin, offline, collect, session):
            self.assertTrue(offline and collect)
            if session["turn"]>1:
                self.assertEqual(session["history"], HISTORY)
            return {"code":0, "files":dict(files), "text":"sanitized receipt", "session_jsonl":HISTORY}

        files = {"app.py":"output"}
        with patch.dict(self.namespace, {"agent_turn":use_scratch,
                                         "probe":lambda:{"agentReady":True},"isolated":fake_isolated}):
            first = self.namespace["job"](request(1, input="Run offline compatibility trial"), files)
            second = self.namespace["job"](request(2, input="Continue offline compatibility trial"), files)
        self.assertEqual(first["turn"], 1)
        self.assertFalse(first["continued"])
        self.assertEqual(second["turn"], 2)
        self.assertTrue(second["continued"])
        self.assertNotIn("session_jsonl", first)
        self.assertNotIn("private fixture", json.dumps(second))

    def test_job_refuses_to_stage_history(self):
        root = self.root
        raw_turn = self.namespace["agent_turn"]

        @contextmanager
        def use_scratch(req):
            with raw_turn(req, root) as scope:
                yield scope

        def fake_isolated(files, *args, **kwargs):
            return {"code":0, "files":dict(files, **{"a.txt":HISTORY}),
                    "text":"sanitized receipt", "session_jsonl":HISTORY}

        with patch.dict(self.namespace, {"agent_turn":use_scratch,
                                         "probe":lambda:{"agentReady":True},"isolated":fake_isolated}):
            with self.assertRaises(ValueError):
                self.namespace["job"](request(1, input="Run offline compatibility trial"), {"app.py":"output"})
        self.assertEqual(self.inspect()["phase"], "forgotten")


if __name__=="__main__":
    unittest.main()
