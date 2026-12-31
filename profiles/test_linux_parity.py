"""Offline optional Linux profile tests using disposable files and a mocked Container CLI."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from profile_backend import Profiles, identity, token, validate_profile
from credential_sources import binary_digest, manager_arguments, parse_pins, resolve_command
import throwaway_reviews
from test_profiles import FixtureProfiles


class LinuxProfilesTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.work = Path(directory.name).resolve()
        private = self.work / "private"
        private.mkdir(mode=0o700)
        self.host = FixtureProfiles(private)
        self.host._environment()
        self.host.volume.mkdir(mode=0o700)
        self.host.lima.mkdir(mode=0o700)
        self.host.enrolled = {"profiles": {}}
        self.home = self.work / "home"
        self.home.mkdir(mode=0o700)
        self.tools = self.work / "tools"
        self.tools.mkdir(mode=0o700)

    def test_password_manager_exact_read_shapes(self):
        self.assertEqual(manager_arguments(["op", "read", "op://Development/Test/token"], self.home)[0], "op")
        self.assertEqual(manager_arguments(["pass-cli", "item", "view", "pass://Development/Test/token"], self.home)[0],
                         "pass-cli")
        args = ["keepassxc-cli", "show", "-s", "-a", "password", "Keys/project.kdbx", "Service/Test"]
        self.assertEqual(manager_arguments(args, self.home)[2], self.home / "Keys/project.kdbx")
        bad = [
            ["/bin/sh", "-c", "printf A"], ["op", "read", "--help"],
            ["op", "read", "op://D/T/token?secret"], ["op", "read", "op://D/../token"],
            ["pass-cli", "item", "delete", "pass://D/T/token"],
            ["keepassxc-cli", "show", "-s", "-a", "password", "../outside.kdbx", "Item"],
            ["keepassxc-cli", "show", "-q", "-a", "password", "test.kdbx", "Item"],
            ["keepassxc-cli", "show", "-s", "-a", "password", "test.kdbx", "--option"],
        ]
        for attempt in bad:
            with self.subTest(attempt=attempt), self.assertRaises(ValueError):
                manager_arguments(attempt, self.home)

    def test_manager_requires_opt_in_digest_native_binary_and_safe_path(self):
        binary = self.tools / "op"
        binary.write_bytes(bytes.fromhex("cffaedfe") + b"synthetic header only")
        binary.chmod(0o700)
        pin = binary_digest(binary)
        pins = parse_pins(["op=" + pin])
        command = ["op", "read", "op://D/T/token"]
        kwargs = dict(home=self.home, path=str(self.tools), blocked=lambda _: False)
        resolved, name = resolve_command(command, pins, **kwargs)
        self.assertEqual((resolved[0], name), (str(binary), "op"))
        with self.assertRaises(ValueError):
            resolve_command(command, {}, **kwargs)
        with self.assertRaises(ValueError):
            resolve_command(command, pins, **{**kwargs, "blocked": lambda _: True})
        binary.write_bytes(bytes.fromhex("cffaedfe") + b"changed")
        with self.assertRaisesRegex(ValueError, "enrolled digest"):
            resolve_command(command, pins, **kwargs)
        binary.write_text("#!/bin/sh\nexit 0\n")
        with self.assertRaisesRegex(ValueError, "native macOS"):
            resolve_command(command, pins, **kwargs)

    def test_pinned_upstream_parser_sees_manager_but_plan_hides_arguments(self):
        upstream = os.environ.get("AI_VAULT_TEST_UPSTREAM")
        if not upstream:
            self.skipTest("Set AI_VAULT_TEST_UPSTREAM for pinned proxy parser")
        self.host._environment()
        self.host.upstream = Path(upstream).resolve()
        manager = self.tools / "op"
        manager.write_bytes(bytes.fromhex("cffaedfe") + b"not a runnable program")
        manager.chmod(0o700)
        self.host.env["PATH"] = str(self.tools) + ":/usr/bin:/bin"
        pin = binary_digest(manager)
        self.host.services.write_text(json.dumps({
            "github": {"key_command": ["op", "read", "op://Private/User/github"]},
            "sample": {"url": "https://example.invalid/api", "allow": ["GET /notes"],
                       "key_command": ["op", "read", "op://Private/User/service"]},
        }))
        profile = validate_profile("linux", {
            "mode": "live", "source": str(self.work / "sample"), "argv": ["/usr/bin/make", "test"],
            "services": ["sample"], "github": "owner/repo", "managerPins": {"op": pin},
        })
        with patch.object(self.host, "_checked", lambda args, **kw: subprocess.check_output(
                args, input=kw["stdin"], env={"PATH": "/usr/bin:/bin"}).decode()):
            rules, scope = self.host._proxy_rules(profile, enrollment=True)
            self.assertEqual(rules["github"]["key_command"][0], str(manager))
            self.assertIn("GitHub repository owner/repo", "\n".join(scope))
            self.assertIn("Host credential source · 1Password", scope)
            self.assertNotIn("op://", "\n".join(scope))
            self.assertNotIn(str(manager), "\n".join(scope))

    @unittest.skipUnless(sys.platform == "darwin", "Atomic apply runs on the Mac host")
    def test_apply_keeps_omissions_and_preserves_entire_previous_destination(self):
        reviews = self.work / "reviews"
        reviews.mkdir(mode=0o700)
        stage = self.work / "stage"
        stage.mkdir(mode=0o700)
        (stage / "old.py").write_text("updated")
        (stage / "new.py").write_text("added")
        baseline = {"old.py": "old", "keep.py": "keep"}
        receipt = reviews / throwaway_reviews.seal(stage, reviews, "trial", baseline)
        destination = self.work / "disposable"
        destination.mkdir(mode=0o700)
        for name, text in baseline.items():
            (destination / name).write_text(text)
        original = identity(destination)
        key, changes, _ = throwaway_reviews.plan_apply(receipt, "trial", destination)
        self.assertEqual(changes, {"added": ["new.py"], "modified": ["old.py"], "omitted": ["keep.py"]})
        (destination / "old.py").write_text("drift")
        with self.assertRaises(ValueError):
            throwaway_reviews.apply(receipt, "trial", destination, key)
        (destination / "old.py").write_text("old")
        backup = throwaway_reviews.apply(receipt, "trial", destination, key)
        self.assertEqual(identity(backup), original)
        self.assertEqual((backup / "old.py").read_text(), "old")
        self.assertFalse((backup / "new.py").exists())
        self.assertEqual((destination / "new.py").read_text(), "added")
        self.assertEqual((destination / "keep.py").read_text(), "keep")
        (receipt / "files" / "new.py").write_text("unapproved")
        with self.assertRaisesRegex(ValueError, "Snapshot changed"):
            throwaway_reviews.inspect(receipt, "trial")

    def test_actual_ai_tmp_with_real_parser_and_disposable_mock_container(self):
        upstream = os.environ.get("AI_VAULT_TEST_UPSTREAM")
        rsync = os.environ.get("AI_VAULT_TEST_RSYNC")
        if not upstream or not rsync:
            self.skipTest("Set AI_VAULT_TEST_UPSTREAM and AI_VAULT_TEST_RSYNC for the parser fixture")
        src = Path(upstream).resolve()
        root = Path(__file__).resolve().parents[1]
        project = self.work / "parser"
        subprocess.run([sys.executable, "-I", "-B", root / "test/real_project.py", src, project], check=True)
        initial = subprocess.run([sys.executable, "-I", "-B", "tests/test_roam.py"], cwd=project,
                                 capture_output=True)
        self.assertNotEqual(initial.returncode, 0)
        self.assertIn(b"FAILED (failures=2)", initial.stderr)
        (project / ".env").write_text("TEST_FIXTURE=not_a_secret")
        self.host.enrolled["profiles"]["trial"] = {"mode": "ephemeral-copy", "source": str(project),
                                                  "argv": ["/usr/bin/python3", "-I", "-B", "tests/test_roam.py"]}
        (self.host.upstream / "shell").mkdir(parents=True)
        (self.host.upstream / "bin").mkdir()
        (self.host.upstream / "config").mkdir()
        for name in ("shell/ai-sandbox.zsh", "bin/ai-sandbox", "bin/ai-vault-stage.py", "config/copy-excludes"):
            shutil.copyfile(src / name, self.host.upstream / name)
        (self.host.upstream / "bin/ai-sandbox").chmod(0o700)
        record = self.work / "mock-witness.txt"
        container = self.tools / "container"
        container.write_text("#!" + sys.executable + "\n" + """
import os, pathlib, subprocess, sys
args = sys.argv[1:]
assert args[:2] == ['run', '--rm']
assert '--apply' not in args
assert args[-3:] == ['127.0.0.1:1/pi-roam/ai-ephemeral:local', 'bash', '-s']
assert args.count('-v') == 1
mount, workspace = args[args.index('-v') + 1].split(':', 1)
mount = pathlib.Path(mount)
assert workspace == '/workspace' and mount.name.startswith('ai-tmp-copy.')
assert not (mount / '.env').exists()
subprocess.run(['/usr/bin/patch','-p1','-i',os.environ['PARSER_PATCH']], cwd=mount,
               check=True, capture_output=True)
(mount / 'fixture-note.txt').write_text('disposable proof')
(mount / 'README.md').unlink()
run = subprocess.run(['/bin/bash','-s'], cwd=mount, input=sys.stdin.buffer.read(),
                     capture_output=True, env={'PATH':'/usr/bin:/bin','LANG':'C'})
pathlib.Path(os.environ['MOCK_RECORD']).write_bytes(run.stdout + run.stderr)
raise SystemExit(run.returncode)
""")
        container.chmod(0o700)
        exe = self.host._environment
        def environment():
            current = exe()
            self.host.env.update(HOME=str(self.home), AI_VAULT_HOME=str(self.host.upstream),
                                 AI_VAULT_VOL=str(self.host.volume), AI_VAULT_LIMA=str(self.host.lima),
                                 AI_VAULT_ACTIVITY="off", AI_VAULT_RSYNC=str(Path(rsync).resolve()),
                                 PARSER_PATCH=str(root / "test/compatibility.patch"), MOCK_RECORD=str(record),
                                 PATH="/usr/bin:/bin:/usr/sbin")
            return current
        with patch.object(self.host, "_environment", environment), \
             patch.object(self.host, "_container", return_value=(container, "synthetic")), \
             patch.object(self.host, "_command", lambda *a, **kw: Profiles._command(self.host, *a, **kw)):
            req = self.host.plan("trial", "run")
            result = self.host.execute("trial", "run", req["key"])
            self.assertEqual(result["code"], 0)
            self.assertIn("Ran 4 tests", record.read_text())
            files = self.host.review_path("trial", result["review"])
            self.assertFalse((files / ".env").exists())
            self.assertIn("Gemini CLI", (files / "bin/ai_vault_activity.py").read_text())
            self.assertEqual((files / "fixture-note.txt").read_text(), "disposable proof")
            self.assertTrue((project / "README.md").exists())
            self.assertNotIn("r\"\\bpi[- ]roam\\b\"", (project / "bin/ai_vault_activity.py").read_text())
            self.assertFalse((project / "fixture-note.txt").exists())


if __name__ == "__main__":
    unittest.main()
