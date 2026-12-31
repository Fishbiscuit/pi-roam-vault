"""Offline tests for the CLI setup wizard and its host-side consent boundary."""

import argparse
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import plistlib
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import onboard


class OnboardTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name).resolve()
        self.args = argparse.Namespace(
            upstream=self.root / "upstream", project=self.root / "project",
            config=self.root / "new-config", bundle=self.root / "Vault.sparsebundle",
            volume=Path("/Volumes/VaultTrial"), alias="demo", sample=True,
            desktop_controls=True, allow_detach=True, test=None, chatgpt_relay=False, model=None,
        )
        self.lima = self.root / "limactl"
        self.rsync = self.root / "rsync"
        self.output = io.StringIO()
        self.redirect = redirect_stdout(self.output)
        self.redirect.__enter__()
        self.addCleanup(self.redirect.__exit__, None, None, None)

    def test_native_version_gate(self):
        self.assertEqual(onboard.version_at_least("limactl version 2.3.2", r"version (\d+)\.(\d+)\.(\d+)", (2, 3, 0)),
                         "version 2.3.2")
        with self.assertRaisesRegex(ValueError, "2.3.0"):
            onboard.version_at_least("limactl version 2.2.1", r"version (\d+)\.(\d+)\.(\d+)", (2, 3, 0))
        with self.assertRaisesRegex(ValueError, "3.5.2"):
            onboard.version_at_least("openrsync version 1.0.0", r"\brsync\s+version (\d+)\.(\d+)\.(\d+)", (3, 5, 2))

    def test_enrollment_cancelled_before_writes(self):
        commands = []
        result = onboard.enroll(self.args, self.lima, self.rsync, lambda _: "yes", commands.append)
        self.assertFalse(result)
        self.assertEqual(commands, [])
        self.assertFalse(self.args.project.exists())
        self.assertFalse(self.args.config.exists())

    def test_sample_enrollment_uses_fixed_helpers(self):
        commands = []
        self.assertTrue(onboard.enroll(self.args, self.lima, self.rsync,
                                       lambda _: "ENROLL demo", commands.append))
        scripts = [Path(argv[3]).name for argv in commands]
        self.assertEqual(scripts, ["real_project.py", "configure.py", "configure.py"])
        self.assertEqual(commands[1][4:7], ["--config", self.args.config, "init"])
        self.assertIn("--desktop-controls", commands[1])
        self.assertIn("--allow-detach", commands[1])
        self.assertEqual(commands[2][6:12], ["add", "demo", self.args.project, "--agent", "offline", "--command"])
        self.assertEqual(commands[2][13:], ["--test", *onboard.SAMPLE_TEST])

    def test_existing_real_project_enrollment_uses_its_test(self):
        self.args.sample = False
        self.args.project.mkdir()
        (self.args.project / "Makefile").write_text("check:\n\t@true\n")
        self.args.test = ["/usr/bin/make", "check"]
        commands = []
        self.assertTrue(onboard.enroll(self.args, self.lima, self.rsync,
                                       lambda _: "ENROLL demo", commands.append))
        self.assertEqual(len(commands), 2)
        self.assertIn("off", commands[-1])
        self.assertEqual(commands[-1][-3:], ["--test", "/usr/bin/make", "check"])

    def test_matching_config_and_alias_are_reused(self):
        previous = {"projects": {"demo": {
            "source": str(self.args.project), "test": onboard.SAMPLE_TEST,
            "agent": "offline", "command": "offline", "providers": False,
        }}}
        with patch.object(onboard, "check_config", return_value=previous):
            self.assertTrue(onboard.enroll(self.args, self.lima, self.rsync, self.fail, self.fail))
        previous["projects"]["demo"]["command"] = "network"
        with patch.object(onboard, "check_config", return_value=previous):
            with self.assertRaisesRegex(ValueError, "different settings"):
                onboard.enroll(self.args, self.lima, self.rsync, self.fail, self.fail)

    def test_existing_config_detects_outdated_helper(self):
        cfg = {
            "base": "vault-base", "upstream": str(self.args.upstream), "volume": str(self.args.volume),
            "bundle": str(self.args.bundle), "rsync": str(self.rsync),
            "path": onboard.helper_path(self.lima, self.rsync), "home": str(Path.home()),
            "user": onboard.getpass.getuser(), "pins": onboard.read(onboard.HERE / "upstream.json"),
            "allowDetach": True, "desktop": onboard.read(onboard.HERE / "desktop.json"), "projects": {},
        }
        self.args.config.mkdir(mode=0o700)
        file = self.args.config / "vault.json"
        file.write_text(json.dumps(cfg))
        file.chmod(0o600)
        for directory in ("backend", "profiles"):
            shutil.copytree(onboard.HERE / directory, self.args.config / directory)
        self.assertEqual(onboard.check_config(self.args, self.lima, self.rsync), cfg)
        (self.args.config / "backend" / "broker.py").write_text("# older plugin helper\n")
        with self.assertRaisesRegex(ValueError, "installed helper differs"):
            onboard.check_config(self.args, self.lima, self.rsync)

    def test_rejects_alias_and_tool_substitution(self):
        self.args.alias = "unsafe\nname"
        with self.assertRaisesRegex(ValueError, "alias"):
            onboard.enroll(self.args, self.lima, self.rsync, self.fail, self.fail)
        self.args.sample = False
        self.args.test = ["/bin/sh", "-c", "true"]
        with self.assertRaises(ValueError):
            onboard.enroll(self.args, self.lima, self.rsync, self.fail, self.fail)

    def test_encrypted_template_uses_only_named_image(self):
        volume = self.args.volume
        bundle = self.args.bundle
        bundle.mkdir()
        listing = {
            "name": "vault-base", "status": "Stopped",
            "config": {"vmType": "vz", "arch": "aarch64", "os": "Linux",
                       "networkOpts": {"hostLoopback": False}},
        }
        mounted = {"image-path": str(bundle), "image-encrypted": True,
                   "system-entities": [{"mount-point": str(volume)}]}
        inputs = [plistlib.dumps({"images": [mounted]}), json.dumps(listing).encode()]
        with patch.object(Path, "is_mount", return_value=True), patch.object(onboard, "safe"), \
                patch.object(onboard, "tool_output", side_effect=inputs) as tool:
            self.assertIn("Stopped Linux ARM64", onboard.template_check(self.lima, bundle, volume))
            self.assertEqual(tool.call_args.args, (
                [self.lima, "list", "--json", "vault-base"], {"LIMA_HOME": str(volume / "lima")},
            ))
        mounted["image-encrypted"] = False
        with patch.object(Path, "is_mount", return_value=True), \
                patch.object(onboard, "tool_output", return_value=plistlib.dumps({"images": [mounted]})) as tool:
            with self.assertRaisesRegex(ValueError, "requested encrypted image"):
                onboard.template_check(self.lima, bundle, volume)
            self.assertEqual(tool.call_count, 1)

    def test_prints_only_explicit_disposable_install_target(self):
        self.args.pi_dir = self.root / "disposable pi"
        self.args.release = self.root / "release"
        self.args.node_archive = self.root / "node.tar.xz"
        self.args.pi_package = self.root / "pi-package"
        onboard.launch_instructions(self.args)
        output = self.output.getvalue()
        self.assertIn("provision.py", output)
        self.assertIn(f"pi-roam --dir '{self.args.pi_dir}' plugin install", output)
        self.assertNotIn("--yes", output)

    def test_container_checks_cached_loopback_tag_without_pull_flag(self):
        container = str(self.root / "container")
        with patch.object(onboard.shutil, "which", return_value=container), \
                patch.object(onboard, "tool_path", return_value=container), \
                patch.object(onboard, "tool_output", side_effect=[b"", b'[{"digest":"demo"}]']) as tool:
            actual = onboard.container_check("/local/bin")
        self.assertIn(onboard.LOCAL_IMAGE, actual)
        self.assertEqual([call.args[0] for call in tool.call_args_list], [
            [container, "system", "status"],
            [container, "image", "inspect", "127.0.0.1:1/pi-roam/ai-ephemeral:local"],
        ])

    def test_relay_requires_public_sample_and_supported_model(self):
        argv = ["enroll", "--upstream", str(self.root)]
        for options in (
            ["--chatgpt-relay", "--model", "gpt-6-luna"],
            ["--public-project"],
            ["--public-project", "--sample", "--chatgpt-relay", "--model", "gpt-6-luna"],
            ["--chatgpt-relay", "--sample"],
            ["--model", "gpt-6-luna"],
            ["--chatgpt-relay", "--sample", "--model", "other"],
        ):
            with self.subTest(options=options), patch.object(sys, "stderr", io.StringIO()):
                with self.assertRaises(SystemExit):
                    onboard.parse([*argv, *options])

    def test_relay_enrolls_provider_flags_and_prints_token_free_start(self):
        self.args.chatgpt_relay = True
        self.args.model = "gpt-6-luna"
        self.args.release = self.root / "release"
        self.args.pi_dir = None
        self.args.node_archive = self.root / "node.tar.xz"
        self.args.pi_package = self.root / "pi-package"
        commands = []
        with patch.object(onboard, "check_source"):
            self.assertTrue(onboard.enroll(self.args, self.lima, self.rsync,
                                           lambda _: "ENROLL demo", commands.append))
        argv = commands[-1]
        self.assertIn("--chatgpt-relay", argv)
        self.assertEqual(argv[argv.index("--agent") + 1], "provider")
        self.assertEqual(argv[argv.index("--provider") + 1], "openai")
        self.assertEqual(argv[argv.index("--model") + 1], "gpt-6-luna")
        self.assertEqual(argv[argv.index("--command") + 1], "offline")
        onboard.launch_instructions(self.args)
        output = self.output.getvalue()
        self.assertIn("codex-relay.mjs", output)
        self.assertIn(f"--registry {self.args.config / 'relay.json'} --model gpt-6-luna", output)
        self.assertIn('"ready":true', output)
        for secret in ("Bearer", "OPENAI_API_KEY", "token"):
            self.assertNotIn(secret, output)

    def test_relay_rejects_existing_sample_with_nonmatching_test_file(self):
        self.args.chatgpt_relay = True
        self.args.model = "gpt-5.3-codex"
        for name in onboard.read(onboard.HERE / "test/guest-observed.json")["source"]:
            original = self.args.upstream / name
            project = self.args.project / name
            original.parent.mkdir(parents=True, exist_ok=True)
            project.parent.mkdir(parents=True, exist_ok=True)
            original.write_text("Changed sample text")
            project.write_text("Changed sample text")
        with self.assertRaisesRegex(ValueError, "pristine public MIT sample"):
            onboard.check_source(self.args)

    def test_not_a_terminal(self):
        with patch.object(onboard, "parse", return_value=argparse.Namespace(
            **{**vars(self.args), "sample": False, "lima": None, "rsync": None, "action": "enroll",
               "release": self.root, "node_archive": None, "pi_package": None}
        )), patch.object(onboard, "tool_path", return_value=self.lima), patch.object(onboard, "tool_output", side_effect=[
            b"limactl version 2.3.2", b"rsync version 3.5.3", b"jq 1",
        ]), patch.object(onboard, "mac_check", return_value="OK"), patch.object(onboard, "release_check"), \
                patch.object(onboard, "upstream_check"), patch.object(onboard, "template_check"), \
                patch.object(onboard, "container_check"), \
                patch.object(sys.stdin, "isatty", return_value=False), patch.object(onboard, "enroll") as enroll:
            with self.assertRaisesRegex(ValueError, "interactive terminal"):
                onboard.run([])
            enroll.assert_not_called()


if __name__ == "__main__":
    unittest.main()
