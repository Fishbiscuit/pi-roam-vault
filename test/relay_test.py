"""Exercise the pinned AI Vault relay against an offline loopback fixture."""

from contextlib import closing, contextmanager
import copy
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
import relay


BOOT = "b085294a-9d33-4a1a-ad6c-06d6e1b49a82"
VM_NAME = "roam-0123456789abcd"


def private_write(path, content):
    if isinstance(content, str):
        content = content.encode()
    path.write_bytes(content)
    path.chmod(0o600)


@contextmanager
def fixture():
    received = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            received.append((self.path, self.headers["Authorization"], body))
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        worker = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        worker.start()
        try:
            yield server.server_port, received
        finally:
            server.shutdown()
            worker.join()


def request(port, path, token):
    with closing(http.client.HTTPConnection("127.0.0.1", port, timeout=3)) as client:
        client.request("POST", path, body=b'{"model":"fixture-model"}',
                       headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
        response = client.getresponse()
        return response.status, response.read()


class RelayTest(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory(prefix="roam-relay-test-")
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name).resolve()
        self.volume = self.root / "volume"
        self.volume.mkdir()
        self.lima = self.root / "lima"
        self.lima.mkdir()
        self.instance = self.lima / VM_NAME
        self.instance.mkdir()
        self.key = self.lima / "_config" / "user"
        self.key.parent.mkdir()
        self.known = self.instance / "ssh.known_hosts"
        private_write(self.key, "fixture identity")
        private_write(self.known, "fixture known host")
        self.ssh_config = self.instance / "ssh.config"
        self.ssh_data = {
            "HostName": "127.0.0.1",
            "Port": "45678",
            "User": "pilot",
            "IdentityFile": str(self.key),
            "HostKeyAlias": "lima-" + VM_NAME,
            "UserKnownHostsFile": str(self.known),
        }
        self.write_ssh_config()
        self.v = SimpleNamespace(
            root=self.root, vm=VM_NAME, lima=self.lima, vol=self.volume,
            project={"provider": "openai", "model": "fixture-model"},
            c={"pins": {"bin/ai-proxy": relay.PROXY_PIN, "bin/ai_vault_activity.py": relay.ACTIVITY_PIN}},
            status=lambda: {"state": "Running"},
            witness=lambda: BOOT,
        )
        self.metadata = {
            "port": 45834,
            "token": "ab" * 32,
            "model": "fixture-model",
            "expiry": int(time.time()) + 180,
        }
        self.write_lease()

    def write_lease(self, **changes):
        fields = {**self.metadata, **changes}
        private_write(self.root / "relay.json", json.dumps(fields))

    def write_ssh_config(self, suffix=""):
        content = "\n".join(f"  {key} {json.dumps(value)}" for key, value in self.ssh_data.items())
        private_write(self.ssh_config, f"Host lima-{VM_NAME}\n{content}\n{suffix}\n")

    def test_approval_cannot_be_used_for_a_different_endpoint_or_expiry(self):
        approved=relay.lease_fingerprint(relay.read_lease(self.v))
        for change in ({"port":45611},{"expiry":self.metadata["expiry"]+10},{"token":"77"*32}):
            self.write_lease(**change)
            with self.assertRaisesRegex(ValueError,"after review"):
                with relay.open_relay(self.v,BOOT,approved):
                    self.fail("Accepted replaced relay")

    def test_lease_ignores_non_enrolled_fields_and_impostors(self):
        self.assertEqual(relay.read_lease(self.v).model, "fixture-model")
        self.assertNotIn(self.metadata["token"], repr(relay.read_lease(self.v)))
        for changes in (
            {"expiry": int(time.time()) - 1}, {"expiry": int(time.time()) + 4000},
            {"expiry": "future"}, {"token": "abc"}, {"model": "unapproved"},
            {"port": True}, {"port": 443}, {"port": 65536}, {"url": "https://example.invalid"},
        ):
            with self.subTest(changes=changes):
                self.write_lease(**changes)
                with self.assertRaises(ValueError):
                    relay.read_lease(self.v)
        self.write_lease()
        self.v.project["provider"] = "anthropic"
        with self.assertRaisesRegex(ValueError, "model"):
            relay.read_lease(self.v)

    def test_lease_rejects_duplicate_json_fields_and_unsafe_modes_links(self):
        path = self.root / "relay.json"
        private_write(path, json.dumps(self.metadata)[:-1] + ', "port": 5000}')
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            relay.read_lease(self.v)
        self.write_lease()
        path.chmod(0o644)
        with self.assertRaisesRegex(ValueError, "permissions"):
            relay.read_lease(self.v)
        path.chmod(0o600)
        with TemporaryDirectory(dir=self.root) as alternate:
            linked = Path(alternate) / "copy"
            os.link(path, linked)
            with self.assertRaisesRegex(ValueError, "links"):
                relay.read_lease(self.v)
        test_only_file = self.root / "test-file.json"
        path.rename(test_only_file)
        path.symlink_to(test_only_file.name)
        with self.assertRaisesRegex(ValueError, "canonical"):
            relay.read_lease(self.v)

    def test_ssh_uses_fixed_local_endpoint_and_ignores_executable_config(self):
        self.write_ssh_config('Match exec "false"\n Include /unused\n ProxyCommand false\n')
        argv = relay.ssh_argv(self.v, 45689)
        self.assertEqual(argv[:3], ["/usr/bin/ssh", "-F", "/dev/null"])
        self.assertEqual(argv[-2:], ["127.0.0.1", "/bin/cat"])
        self.assertIn("127.0.0.1:45689:127.0.0.1:45689", argv)
        self.assertIn("StrictHostKeyChecking=yes", argv)
        self.assertNotIn(str(self.ssh_config), argv)
        self.assertNotIn("false", argv)
        self.assertNotIn("/unused", argv)
        self.assertNotIn(self.metadata["token"], argv)

    def test_ssh_rejects_external_endpoint_and_wrong_identity(self):
        base = copy.copy(self.ssh_data)
        for field, value in (
            ("HostName", "192.0.2.1"), ("Port", "65536"), ("User", "user;id"),
            ("HostKeyAlias", "lima-wrong"), ("IdentityFile", "/unused/key"),
            ("UserKnownHostsFile", "/unused/hosts"),
        ):
            with self.subTest(field=field):
                self.ssh_data = {**base, field: value}
                self.write_ssh_config()
                with self.assertRaises(ValueError):
                    relay.ssh_argv(self.v, 45689)
        self.ssh_data = base
        self.write_ssh_config("  HostName 127.0.0.1")
        with self.assertRaises(ValueError):
            relay.ssh_argv(self.v, 45689)

    def test_tunnel_acknowledgement_and_cleanup_with_local_child(self):
        programs = ([sys.executable, "-I", "-B", "-u", "-c",
                     "import sys; sys.stdout.buffer.write(sys.stdin.buffer.readline()); "
                     "sys.stdout.flush(); sys.stdin.buffer.read()"], [sys.executable, "-I", "-B", "-c", "raise SystemExit(1)"])
        for should_succeed, program in enumerate(reversed(programs)):
            launched = []

            def fake_argv(*args):
                return program

            def spawn(*args, **kwargs):
                child = real_spawn(*args, **kwargs)
                launched.append(child)
                return child

            real_spawn = subprocess.Popen
            with patch.object(relay, "ssh_argv", fake_argv), patch.object(relay.subprocess, "Popen", spawn):
                if should_succeed:
                    with relay.reverse_tunnel(self.v, 45689):
                        self.assertIsNone(launched[0].poll())
                else:
                    with self.assertRaises((BrokenPipeError, ValueError)):
                        with relay.reverse_tunnel(self.v, 45689):
                            self.fail("An exited tunnel acknowledged setup")
            self.assertIsNotNone(launched[0].poll())

    def test_refuses_stale_boot_before_and_after_tunnel(self):
        with patch.object(relay, "host_proxy") as proxy:
            self.v.witness = lambda: "f" * 36
            with self.assertRaisesRegex(ValueError, "boot changed"):
                with relay.open_relay(self.v, BOOT):
                    self.fail("Wrong VM boot authorized")
            proxy.assert_not_called()
        self.v.witness = unittest.mock.Mock(side_effect=[BOOT, "f" * 36])
        events = []

        @contextmanager
        def proxy(_v, _lease, _capability, _activity):
            try:
                yield 45500
            finally:
                events.append("proxy closed")

        @contextmanager
        def tunnel(_v, _port):
            try:
                yield
            finally:
                events.append("tunnel closed")

        with patch.object(relay, "record_activity"), patch.object(
            relay, "host_proxy", proxy,
        ), patch.object(relay, "reverse_tunnel", tunnel):
            with self.assertRaisesRegex(ValueError, "boot changed"):
                with relay.open_relay(self.v, BOOT):
                    self.fail("Wrong VM boot authorized after tunnel")
        self.assertEqual(events, ["tunnel closed", "proxy closed"])

    def setup_upstream(self):
        upstream = os.environ.get("AI_VAULT_TEST_UPSTREAM")
        if not upstream:
            self.skipTest("No local upstream checkout configured")
        self.v.src = Path(upstream).resolve()

    def activity(self):
        logs = list((self.volume / "activity").glob("*.jsonl"))
        self.assertEqual(len(logs), 1)
        log = logs[0]
        self.assertEqual(log.stat().st_mode & 0o777, 0o600)
        self.assertRegex(log.name, r"^[0-9]{8}-[0-9]{6}-[0-9a-f]{6}\.jsonl$")
        return log.stem, [json.loads(line) for line in log.read_text().splitlines()]

    def test_actual_pinned_proxy_only_forwards_responses_and_substitutes_bearer(self):
        self.setup_upstream()
        expected = []
        active = []

        @contextmanager
        def tunnel(_v, port):
            active.append(port)
            try:
                yield
            finally:
                active.remove(port)

        with fixture() as (upstream_port, received):
            self.write_lease(port=upstream_port)
            with patch.object(relay, "reverse_tunnel", tunnel), relay.open_relay(self.v, BOOT) as extra:
                url = urlsplit(extra["OPENAI_BASE_URL"])
                self.assertEqual((url.netloc, url.path), (f"127.0.0.1:{active[0]}", "/openai/v1"))
                self.assertRegex(extra["OPENAI_API_KEY"], re.compile(r"^ai_cap_[a-f0-9]{48}$"))
                self.assertNotEqual(extra["OPENAI_API_KEY"], self.metadata["token"])
                self.assertEqual(request(url.port, "/openai/v1/responses", self.metadata["token"])[0], 401)
                self.assertEqual(request(url.port, "/openai/v1/private-marker?token=raw-secret",
                                         extra["OPENAI_API_KEY"])[0], 403)
                self.assertEqual(request(url.port, "/openai/v1/responses", extra["OPENAI_API_KEY"])[0], 200)
                expected.append(("/v1/responses", "Bearer " + self.metadata["token"],
                                 b'{"model":"fixture-model"}'))
                self.assertEqual(received, expected)
            self.assertEqual(active, [])
            with self.assertRaises(ConnectionRefusedError):
                socket.create_connection(("127.0.0.1", url.port), timeout=1)
            journal, events = self.activity()
            self.assertEqual([item["k"] for item in events],
                             ["start", "proxy", "blocked", "blocked", "model", "end"])
            self.assertEqual({key: val for key, val in events[0].items() if key != "t"}, {
                "k": "start", "id": journal, "where": "vault", "vm": VM_NAME,
                "os": "linux", "mode": "relay", "proxy": True,
            })
            self.assertEqual({item["reason"] for item in events[2:4]}, {"unauthorized", "route_not_allowed"})
            self.assertEqual({key: val for key, val in events[4].items() if key not in ("t", "ms")},
                             {"k": "model", "status": 200, "provider": "openai"})
            self.assertEqual({key: val for key, val in events[-1].items() if key != "t"},
                             {"k": "end", "status": 0, "requests": 1, "blocked": 2})
            raw = json.dumps(events)
            for value in ("private-marker", "raw-secret", "fixture-model", self.metadata["token"],
                          extra["OPENAI_API_KEY"], "127.0.0.1", "/v1", "Authorization"):
                self.assertNotIn(value, raw)

    def test_activity_bounds_and_terminal_failure(self):
        self.setup_upstream()
        with self.assertRaisesRegex(RuntimeError, "fixture stops"):
            with relay.record_activity(self.v) as activity:
                for index in range(relay.EVENT_LIMIT + 3):
                    activity.blocked(f"private-{index}", "GET", "/private-fixture")
                raise RuntimeError("fixture stops")
        activity.blocked("unauthorized")
        journal, events = self.activity()
        self.assertEqual(len(events), relay.EVENT_LIMIT + 3)
        self.assertEqual({item.get("reason") for item in events if item["k"] == "blocked"},
                         {"request_refused"})
        self.assertEqual({key: val for key, val in events[-2].items() if key != "t"}, {
            "k": "limit", "what": "blocked", "max": relay.EVENT_LIMIT, "missing": 3,
        })
        self.assertEqual({key: val for key, val in events[-1].items() if key != "t"}, {
            "k": "end", "status": 1, "requests": 0, "blocked": relay.EVENT_LIMIT + 3,
        })

    def test_activity_refuses_symlink_and_unpinned_source(self):
        self.setup_upstream()
        activity = self.volume / "activity"
        real = self.root / "elsewhere"
        real.mkdir()
        activity.symlink_to(real, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "Unsafe Vault activity"):
            with relay.record_activity(self.v):
                self.fail("Symlink accepted")
        self.assertEqual(list(real.iterdir()), [])
        self.v.c["pins"]["bin/ai_vault_activity.py"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "shipped pin"):
            with relay.record_activity(self.v):
                self.fail("Wrong activity source pin accepted")


if __name__ == "__main__":
    unittest.main(verbosity=2)
