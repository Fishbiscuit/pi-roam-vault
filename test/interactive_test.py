"""The terminal service boundary. All subprocess and SSH operations are mocked."""

import base64
import json, re, textwrap
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace
import sys
import unittest
from unittest.mock import patch

BACKEND = Path(__file__).resolve().parents[1] / "backend"
sys.path.insert(0, str(BACKEND))
import interactive


BOOT = "12345678-1234-1234-1234-123456789abc"
ID = "0123456789abcdef" * 2
REVISION = {"alpha.py": "0" * 64}
VM = "roam-0123456789abcd"


class InteractiveTest(unittest.TestCase):
    def engine(self):
        return SimpleNamespace(vm=VM, relay=False, c={"mode": "isolated"},
                               witness=lambda: BOOT, status=lambda: {"state": "Running"},
                               state=lambda: {"files": dict(REVISION)})

    def terminal(self, events=()):
        fake = SimpleNamespace(stdout=BytesIO(b"".join(interactive.packet(event) for event in events)))
        return interactive.TerminalWorker({"boot": BOOT, "id": ID, "key": "f" * 64}, fake, REVISION)

    def test_plan_uses_current_revision_mode_and_existing_lease_only(self):
        v = self.engine()
        v.relay = True
        lease = interactive.open_relay
        with patch.object(interactive, "read_lease", return_value=lease) as read:
            with patch.object(interactive, "lease_fingerprint", return_value="test lease"):
                offline = interactive.plan(v, BOOT, "shell")
                self.assertIn("networking is disabled", offline["body"])
                read.assert_not_called()
                provider = interactive.plan(v, BOOT, "opencode")
                read.assert_called_once_with(v)
                self.assertIn("incur model charges", provider["body"])
                self.assertNotEqual(offline["key"], provider["key"])
                v.state = lambda: {"files": {"alpha.py": "9" * 64}}
                self.assertNotEqual(offline["key"], interactive.plan(v, BOOT, "shell")["key"])

    def test_expiry_rechecked_after_accept_and_read(self):
        from unittest.mock import Mock
        term=self.terminal()
        term.row["expires"]=100
        term.response=Mock(return_value={})
        client=Mock()
        def send(kind):
            msg={"op":kind,"id":term.row["id"],"auth":term.row["key"]}
            client.makefile.return_value=BytesIO(interactive.packet(msg))
            interactive.serve_request(client,term)
        with patch.object(interactive.time,"time",return_value=100):
            for op in ["io","finish","ping"]:
                with self.assertRaisesRegex(ValueError,"grant expired"):send(op)
            term.response.assert_not_called()
            send("discard")
            term.response.assert_called_once()
            self.assertTrue(term.stop)

    def test_terminal_expires_no_later_than_its_session(self):
        self.assertEqual(interactive.terminal_expiry(120000, 100),120)
        self.assertEqual(interactive.terminal_expiry(1900000, 100),1000)
        for end in (99999,100000,2000000,True,None):
            with self.assertRaises(ValueError):interactive.terminal_expiry(end,100)

    def test_provider_revoked_before_owner_reads_final_result(self):
        for clean in (True,False):
            log=[]
            term=self.terminal()
            relay=object()
            stack=interactive.ExitStack()
            stack.callback(log.append,"closed")
            self.assertIs(interactive.expire_transport(term,relay,stack),relay)
            self.assertEqual(log,[])
            if clean:term.result={"code":0}
            else:term.exited=True
            self.assertIsNone(interactive.expire_transport(term,relay,stack))
            self.assertEqual(log,["closed"])
            if clean:self.assertEqual(term.response({"op":"finish"}),{"code":0})

    def test_native_provider_is_explicit_scoped_and_reviewed(self):
        v=self.engine()
        v.providers=True
        v.base="vault-base"
        v.agent="provider"
        v.project={"provider":"openai","model":"chosen-model"}
        with patch("native_provider.load_owner_key", side_effect=AssertionError("early credential lookup")):
            first=interactive.plan(v, BOOT, "opencode")
            self.assertIn("openai / chosen-model",first["body"])
            self.assertIn("Keychain",first["body"])
            self.assertEqual(interactive.plan(v, BOOT, "shell")["network"],"loopback only")
            v.project["model"]="new-model"
            self.assertNotEqual(first["key"],interactive.plan(v, BOOT, "opencode")["key"])
            v.base="vault-pilot"
            with self.assertRaises(ValueError):
                interactive.plan(v, BOOT, "opencode")

    def test_guest_provider_mapping_uses_only_approved_loopback_capability(self):
        from native_provider import PROFILES
        start=interactive.GUEST_PTY.index('    if "provider" in packet')
        end=interactive.GUEST_PTY.index('    elif packet["relay"]:',start)
        snippet=compile(textwrap.dedent(interactive.GUEST_PTY[start:end]),"<guest-env>","exec")
        from tree import need
        for provider,spec in PROFILES.items():
            route=spec[5]
            packet={"base":"vault-base","offline":False,"relay":{
                "provider":provider,"model":"approved-model","baseURL":"http://127.0.0.1:40123"+route,
                "capability":"ai_cap_"+"a"*48}}
            config,env={},{}
            scope=dict(packet=packet,need=need,re=re,config=config,env=env)
            exec(snippet,scope)
            self.assertEqual(env,{spec[0]:packet["relay"]["capability"]})
            self.assertNotIn("ai_cap_",json.dumps(config))
            self.assertEqual(len(config["enabled_providers"]),1)
            packet["relay"]["baseURL"]="https://example.invalid"+route
            with self.assertRaises(ValueError):exec(snippet,scope)

    def test_wrong_boot_host_mode_or_stopped_vm_refused(self):
        v = self.engine()
        with self.assertRaises(ValueError):
            interactive.plan(v, BOOT, "sh -c print")
        with self.assertRaises(ValueError):
            interactive.plan(v, "f" + BOOT[1:], "shell")
        v.status = lambda: {"state": "Stopped"}
        with self.assertRaises(ValueError):
            interactive.plan(v, BOOT, "opencode")

    def test_generated_guest_transport_is_fixed_and_suppresses_ssh_controls(self):
        header = ["/usr/bin/ssh", "-F", "/dev/null", "-T", "-o", "StrictHostKeyChecking=yes",
                  "-o", "ForwardAgent=no", "-o", "ProxyCommand=none"]
        tail = ["-R", "127.0.0.1:65535:127.0.0.1:65535", "--", "127.0.0.1", "/bin/cat"]
        with patch.object(interactive, "ssh_argv", return_value=header + tail):
            command = interactive.terminal_ssh(self.engine())
        self.assertEqual(command[:len(header)], header)
        self.assertIn("EscapeChar=none", command)
        self.assertIn("ClearAllForwardings=yes", command)
        self.assertNotIn("-R", command)
        self.assertEqual(command[-3:-1], ["--", "127.0.0.1"])
        source = interactive.guest_program()
        self.assertLess(len(command[-1].encode()), 128 * 1024)
        compile(source, "<guest>", "exec")
        compile(interactive.GUEST_PTY, "<pty>", "exec")

    def test_terminal_input_counts_utf16_and_bounds_size(self):
        row = {"id": ID, "input": "🧭" * 1024, "cursor": 0, "rows": 80, "cols": 200, "alias": "unused"}
        self.assertEqual(interactive.terminal_request(row)["input"], row["input"])
        for change in ({"input": row["input"] + "a"}, {"cursor": True},
                       {"rows": 81}, {"cols": 201}, {"cursor": -1}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                interactive.terminal_request({**row, **change})

    def test_screen_filter_recognizes_partial_terminal_control_sequences(self):
        s = interactive.ScreenFilter()
        self.assertEqual(s.feed(b"normal\x1b["), "normal")
        self.assertEqual(s.feed(b"31mred\x1b]52;c;"), "\x1b[31mred")
        self.assertEqual(s.feed(b"clipboard-data\x07\x1b]8;;https://fixture.invalid"), "")
        self.assertEqual(s.feed(b"\x1b\\safe\x1bPprivate\x1b\\\x1b[?1049h"), "safe\x1b[?1049h")
        self.assertEqual(s.feed(b"\x1b[6n\x1b[?777h\x1b[8;38;80t"), "")

    def test_screen_filter_drops_exact_capability_split_across_chunks(self):
        s = interactive.ScreenFilter(["ai_cap_" + "b" * 48])
        self.assertEqual(s.feed(b"begin ai_cap_bbbbbbbbb"), "begin ")
        self.assertEqual(s.feed(b"b" * 39 + b" end"), "[filtered] end")
        self.assertEqual(s.feed("中".encode()[:2]), "")
        self.assertEqual(s.feed("中".encode()[2:]), "中")

    def test_incremental_screen_and_verified_exit(self):
        expected = {"code": 0, "hashes": REVISION, "diff": ""}
        term = self.terminal([
            {"event": "ready", "boot": BOOT},
            {"event": "output", "data": base64.b64encode(b"stdout\n").decode()},
            {"event": "result", "data": expected},
        ])
        term.read_guest()
        self.assertEqual(term.response({"op": "io", "input": "", "cursor": 2, "rows": 24, "cols": 80}),
                         {"id": ID, "output": "dout\n", "cursor": 7, "state": "exited", "exitCode": 0})
        self.assertEqual(term.response({"op": "finish"}), expected)
        with self.assertRaises(ValueError):
            term.response({"op": "io", "input": "", "cursor": 8, "rows": 24, "cols": 80})

    def test_ring_reports_reset_and_bounded_read(self):
        term = self.terminal()
        term.ready = True
        term.exited = True
        term.append("x" * (interactive.RING_CHARS + 7))
        view = term.response({"op": "io", "input": "", "cursor": 0, "rows": 24, "cols": 80})
        self.assertTrue(view["reset"])
        self.assertEqual(len(view["output"]), interactive.READ_CHARS)
        self.assertEqual(view["cursor"], interactive.READ_CHARS + 7)

    def test_running_input_goes_to_child_only_and_no_piped_shell_fallback(self):
        term = self.terminal()
        term.ready = True
        request = {"op": "io", "input": "~.\x1b[A\x03", "rows": 10, "cols": 30, "cursor": 0}
        with patch.object(term, "send_input") as writer:
            response = term.response(request)
        writer.assert_called_once_with({"op": "io", "input": request["input"], "rows": 10, "cols": 30})
        self.assertEqual(response["state"], "running")

    def test_exited_screen_drains_before_final_state(self):
        term = self.terminal()
        term.ready = term.exited = True
        term.result = {"code": 0}
        term.append("x" * interactive.READ_CHARS + "last line")
        req = {"op":"io", "input":"", "rows":10, "cols":30, "cursor":0}
        page = term.response(req)
        self.assertEqual(page["state"], "running")
        rest = term.response(dict(req, cursor=page["cursor"]))
        self.assertEqual((rest["state"], rest["output"], rest["exitCode"]), ("exited", "last line", 0))

    def test_candidate_is_bound_and_has_no_raw_workspace_payload(self):
        term = self.terminal()
        legitimate = {"code": 0, "hashes": REVISION, "diff": "review changes",
                      "candidate": "vault-change-" + ID, "after": {"alpha.py": "1" * 64}}
        self.assertEqual(term.check_result(legitimate), legitimate)
        for change in ({"candidate": "/tmp/wrong"}, {"hashes": {}}, {"files": {"alpha.py": "text"}},
                       {"after": {"b.py": "1" * 64}}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                term.check_result({**legitimate, **change})

    def test_no_finish_without_guest_result(self):
        term = self.terminal()
        term.exited = True
        with self.assertRaisesRegex(ValueError, "without a verified review"):
            term.response({"op": "finish"})

    def test_public_io_pins_session_and_forwards_only_bounded_payload(self):
        v = self.engine()
        row = {"expires": int(interactive.time.time()) + 1}
        payload = {"id": ID, "input": "", "cursor": 0, "rows": 20, "cols": 50,
                   "alias": "ignored", "op": "terminalIO"}
        reply = {"id": ID, "state": "running", "output": "", "cursor": 0}
        with patch.object(interactive, "registered", return_value=(None, row)) as reg:
            with patch.object(interactive, "socket_rpc", return_value=reply) as rpc:
                self.assertEqual(interactive.io(v, BOOT, payload), reply)
        reg.assert_called_once_with(v, BOOT, ID)
        rpc.assert_called_once_with(row, {"op": "io", "input": "", "cursor": 0, "rows": 20, "cols": 50})


if __name__ == "__main__":
    unittest.main()
