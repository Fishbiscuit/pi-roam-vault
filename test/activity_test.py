"""Unit checks for the owner-only view of upstream AI Vault activity."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from activity import TAIL_BYTES, read_activity


MOMENT = 1_787_000_000_000
VM = "roam-08e87770294546"


class OwnerActivity(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        self.directory = Path(self.scratch.name) / "activity"
        self.directory.mkdir(mode=0o700)
        self.original = self.directory / "20261231-101030-b12c34.jsonl"

    def record(self, history, *, pathname=None, machine=VM):
        path = pathname or self.original
        rows = [
            dict(t=MOMENT, k="start", vm=machine, proxy=True, where="vault",
                 dir="/Users/private-name", cmd="echo plain-credential"),
            *(dict(t=MOMENT + offset, **row) for offset, row in enumerate(history, 1)),
        ]
        path.write_text("".join(json.dumps(event) + "\n" for event in rows), encoding="utf-8")
        return path

    def test_known_data_only(self):
        self.record([
            dict(k="proxy", providers=["openai", "private-service"]),
            dict(k="tool", n=1, type="command", name="bash", text="echo tool-secret"),
            dict(k="result", n=1, ok=True),
            dict(k="tool", n=2, type="read", name="arbitrary-secret-name", text="/Users/private-path"),
            dict(k="model", provider="openai", model="private-model",
                 status=200, ms=17, **{"in": 42, "out": 18, "cached": 12}, prompt="hidden-prompt"),
            dict(k="api", service="private-service", method="GET", path="/repos/private-team/private-repo/issues?key=secret", status=200),
            dict(k="file", change="changed", path="private-project-file"),
            dict(k="blocked", reason="route_not_allowed", method="POST",
                 path="/openai/v1/chat/oops/path-secret?credential=query-secret"),
            dict(k="blocked", reason="provider_not_configured:private-service", method="spoofed-api-key",
                 path="http://username:password@private-host/models?key=secret"),
            dict(k="limit", what="tool", missing=5),
            dict(k="end", status=0),
        ])
        result, = read_activity(self.directory, VM)
        self.assertEqual((result["where"], result["proxy"], result["status"], result["blocked"]), ("VM", True, 0, 2))
        self.assertEqual(result["state"], "ended")
        self.assertEqual(result["endedAt"], MOMENT + 11)
        self.assertEqual(result["details"][0]["detail"], "5 tool requests omitted")
        wire = json.dumps(result)
        for fragment in (
            "private-", "plain-credential", "tool-secret", "arbitrary-secret-name", "path-secret",
            "spoofed-api-key", "query-secret", "username", "password", "hidden-prompt",
        ):
            self.assertNotIn(fragment, wire)
        for fragment in (
            "Tool reported success", "OpenAI", "HTTP 200", "42 input tokens", "18 output tokens",
            "POST /openai/v1/chat/*/*", "GET /repos/*/*/issues", "Provider not configured",
            "File changed",
        ):
            self.assertIn(fragment, wire)

    def test_route_variables_and_git_paths_never_appear(self):
        self.record([
            dict(k="api", service="github", method="GET", path="/github/repos/messages/contents/issues/chat"),
            dict(k="blocked", reason="route_not_allowed", method="POST", path="/gemini/v1beta/models/contents:generateContent"),
            dict(k="blocked", reason="route_not_allowed", method="DELETE", path="/github/repos;private-repo/messages"),
            dict(k="git", files=[".git/config", "clandestine-git-path"], total=2),
        ])
        result, = read_activity(self.directory, VM)
        wire = json.dumps(result)
        for fragment in ("/github/repos/*/*/issues/*", "/gemini/v1beta/models/*:generateContent",
                         "DELETE", "Git control files changed", "2 affected paths"):
            self.assertIn(fragment, wire)
        for fragment in ("messages", "contents", "chat", "private-repo", ".git/config", "clandestine-git-path"):
            self.assertNotIn(fragment, wire)
        self.assertEqual(result["blocked"], 2)

    def test_current_guest_and_read_while_appending(self):
        self.record([dict(k="blocked", reason="unauthorized", method="POST", path="/openai/v1/responses")])
        self.record([dict(k="end", status=0)], machine="different-guest",
                    pathname=self.directory / "20270201-120540-abcdef.jsonl")
        with self.original.open("ab") as log:
            log.write(b'{"k":"end","status":')
        result, = read_activity(self.directory, VM)
        self.assertEqual(result["state"], "open")
        self.assertIsNone(result["endedAt"])
        self.assertEqual(result["blocked"], 1)
        with self.original.open("ab") as log:
            log.write(f'0,"t":{MOMENT + 2}}}\n'.encode())
        result, = read_activity(self.directory, VM)
        self.assertEqual(result["state"], "ended")
        self.assertEqual(result["endedAt"], MOMENT + 2)

    def test_unsafe_entries_and_invalid_records(self):
        other = self.directory.parent / "secret"
        self.record([dict(k="end", status=0)], pathname=other)
        linked = self.directory / "20261231-101030-b22c34.jsonl"
        linked.symlink_to(other)
        hard_link = self.directory / "20261231-101030-b32c34.jsonl"
        os.link(other, hard_link)
        fifo = self.directory / "20261231-101030-b42c34.jsonl"
        os.mkfifo(fifo)
        self.original.write_bytes(b'"not a start object"\n')
        self.assertEqual(read_activity(self.directory, VM), [])
        directory_link = self.directory.parent / "redirect"
        directory_link.symlink_to(self.directory, target_is_directory=True)
        self.assertEqual(read_activity(directory_link, VM), [])

    def test_partial_tail_keeps_denials_among_other_events(self):
        many_tools = [dict(k="tool", n=n, type="command", name="bash", text="x" * 500)
                      for n in range(TAIL_BYTES // 500 + 40)]
        valid_denial = dict(k="blocked", reason="route_not_allowed", method="GET", path="/openai/v1/secret")
        self.record(many_tools + [valid_denial] + many_tools[-20:] + [dict(k="end", status=4)])
        summary, = read_activity(self.directory, VM)
        self.assertTrue(summary["partial"])
        self.assertEqual(summary["status"], 4)
        self.assertEqual(summary["blocked"], 1)
        self.assertEqual(sum(event["kind"] == "tool" for event in summary["details"]), 12)
        self.assertIn("Route not allowed", [row["title"] for row in summary["details"]])


if __name__ == "__main__":
    unittest.main()
