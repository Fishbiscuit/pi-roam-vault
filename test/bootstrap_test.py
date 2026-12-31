"""Check fresh Linux template setup against an isolated synthetic vault."""

from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

PLUGIN = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PLUGIN / "backend"))
import bootstrap


class Bootstrap(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name).resolve()
        self.volume = self.root / "MountedVault"
        self.volume.mkdir(mode=0o700)
        self.bundle = self.root / "Vault.sparsebundle"
        self.bundle.mkdir(mode=0o700)
        self.plan = bootstrap.Plan(self.root / "upstream", self.root / "limactl",
                                   self.bundle, self.volume, cpus=2, memory=2, disk=6)
        output = redirect_stdout(StringIO())
        output.__enter__()
        self.addCleanup(output.__exit__, None, None, None)

    def test_lima_probe_has_its_own_home(self):
        with patch.object(bootstrap, "command_output", return_value=b"limactl version 2.3.2") as run:
            bootstrap.check_lima(self.plan.lima)
        command, env = run.call_args.args
        self.assertEqual(command, [self.plan.lima, "--version"])
        self.assertEqual(env["HOME"], env["LIMA_HOME"])
        self.assertEqual(env["HOME"], env["XDG_CACHE_HOME"])
        self.assertTrue(env["USER"] and env["USER"] == env["LOGNAME"])
        self.assertNotEqual(env["HOME"], str(Path.home()))
        self.assertFalse(Path(env["HOME"]).exists())
        with patch.object(bootstrap, "command_output", return_value=b"limactl version 2.2.1"):
            with self.assertRaisesRegex(ValueError, "2.3"):
                bootstrap.check_lima(self.plan.lima)

    def test_mount_requires_exact_encrypted_attachment(self):
        record = {"image-path": str(self.bundle), "image-encrypted": True,
                  "system-entities": [{"mount-point": str(self.volume)}]}
        with patch.object(Path, "is_mount", return_value=True), patch.object(bootstrap, "command_output") as run:
            run.return_value = plistlib.dumps({"images": [record]})
            self.assertEqual(len(bootstrap.mount_identity(self.plan)), 2)
            for changed in ({"image-path": str(self.root / "Other.sparsebundle")},
                            {"image-encrypted": False}):
                run.return_value = plistlib.dumps({"images": [{**record, **changed}]})
                with self.assertRaisesRegex(ValueError, "requested encrypted"):
                    bootstrap.mount_identity(self.plan)

    def test_fresh_lima_allows_exact_hardened_override_only(self):
        self.assertIsNone(bootstrap.fresh_lima(self.plan))
        self.plan.override.parent.mkdir(parents=True)
        self.plan.override.write_text(bootstrap.OVERRIDE)
        self.assertEqual(len(bootstrap.fresh_lima(self.plan)), 3)
        self.plan.override.write_text(bootstrap.OVERRIDE.replace("forwardAgent: false", "forwardAgent: true"))
        with self.assertRaisesRegex(ValueError, "override differs"):
            bootstrap.fresh_lima(self.plan)
        self.plan.override.write_text(bootstrap.OVERRIDE)
        (self.plan.lima_home / "vault-base").mkdir()
        with self.assertRaisesRegex(ValueError, "empty dedicated Lima"):
            bootstrap.fresh_lima(self.plan)

    def test_preexisting_setup_record_cannot_be_reused(self):
        self.plan.state.mkdir()
        with self.assertRaisesRegex(ValueError, "already has"):
            bootstrap.fresh_lima(self.plan)

    def test_cancel_and_changed_inputs_leave_volume_untouched(self):
        with patch.object(bootstrap, "preflight", return_value=("original",)):
            self.assertFalse(bootstrap.create(self.plan, lambda _: "yes", self.fail))
        with patch.object(bootstrap, "preflight", side_effect=[("original",), ("changed",)]):
            with self.assertRaisesRegex(ValueError, "changed during confirmation"):
                bootstrap.create(self.plan, lambda _: self.plan.phrase, self.fail)
        self.assertEqual(list(self.volume.iterdir()), [])

    def test_confirmation_creates_private_home_and_records_ready(self):
        identity = ((1, 2), (3, 4))
        pins = {"shell/ai-sandbox.zsh": "verified"}

        def selected_runner(plan, env):
            self.assertEqual(plan, self.plan)
            self.assertEqual(plan.override.read_text(), bootstrap.OVERRIDE)
            self.assertEqual((plan.state / "status").read_text(), "incomplete\n")
            for key in ("HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "TMPDIR"):
                self.assertTrue(Path(env[key]).is_relative_to(plan.state))
            self.assertEqual(env["LIMA_HOME"], str(plan.lima_home))
            self.assertEqual(env["AI_VAULT_BASE_DISK"], "6")
            self.assertEqual(env["AI_VAULT_BASE_MEMORY"], "2")
            self.assertEqual(env["AI_VAULT_BASE_CPUS"], "2")
            self.assertEqual(env["PATH"].split(":")[0], str(plan.lima.parent))

        with patch.object(bootstrap, "preflight", return_value=("lima", identity, pins, None)), \
                patch.object(bootstrap, "mount_identity", return_value=identity), \
                patch.object(bootstrap, "checked_pins", return_value=pins), \
                patch.object(bootstrap, "verify_base") as verify:
            self.assertTrue(bootstrap.create(self.plan, lambda _: self.plan.phrase, selected_runner))
        verify.assert_called_once()
        self.assertEqual((self.plan.state / "status").read_text(), "ready\n")

    def test_runner_error_leaves_incomplete_state_and_never_reports_ready(self):
        def fail_after_start(plan, _env):
            base = plan.lima_home / "vault-base"
            base.mkdir()
            (base / "disk").touch()
            raise ValueError("guest provisioning failed")

        with patch.object(bootstrap, "preflight", return_value=("lima", "mounts", "pins", None)):
            with self.assertRaisesRegex(ValueError, "setup is incomplete"):
                bootstrap.create(self.plan, lambda _: self.plan.phrase, fail_after_start)
        self.assertEqual((self.plan.state / "status").read_text(), "incomplete\n")
        self.assertTrue((self.plan.lima_home / "vault-base/disk").exists())

    def test_verify_base_checks_scope_and_stopped_resources(self):
        guest = self.plan.lima_home / "vault-base"
        guest.mkdir(parents=True)
        (guest / "lima.yaml").write_text("vmType: vz")
        (guest / "disk").touch()
        self.plan.override.parent.mkdir()
        self.plan.override.write_text(bootstrap.OVERRIDE)
        row = {"name": "vault-base", "status": "Stopped", "cpus": 2,
               "memory": 2 * bootstrap.GIB, "disk": 6 * bootstrap.GIB,
               "config": {"os": "Linux", "arch": "aarch64", "vmType": "vz",
                          "mounts": [], "networkOpts": {"hostLoopback": False}, "ssh": {},
                          "containerd": {}, "propagateProxyEnv": False,
                          "portForwards": [{"ignore": True, "proto": "any", "guestPortRange": [1, 65535]}],
                          "user": {"name": "pilot", "uid": 1001}}}
        with patch.object(bootstrap, "command_output", return_value=json.dumps(row).encode()):
            self.assertEqual(bootstrap.verify_base(self.plan, {}), row)
        wrong = {**row, "status": "Running"}
        with patch.object(bootstrap, "command_output", return_value=json.dumps(wrong).encode()):
            with self.assertRaisesRegex(ValueError, "not stopped"):
                bootstrap.verify_base(self.plan, {})
        row["config"]["mounts"] = [{"location": "/unexpected"}]
        with patch.object(bootstrap, "command_output", return_value=json.dumps(row).encode()):
            with self.assertRaisesRegex(ValueError, "isolation"):
                bootstrap.verify_base(self.plan, {})

    def test_upstream_action_and_private_diagnostics(self):
        self.plan.state.mkdir()

        def upstream(argv, **kwargs):
            self.assertEqual(argv[:5], ["/bin/zsh", "-f", "-c", 'source "$1" && vault-init-base --os linux', "ai-vault"])
            self.assertEqual(argv[5], str(self.plan.upstream / "shell/ai-sandbox.zsh"))
            self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
            kwargs["stdout"].write((bootstrap.READY + "\n").encode())
            return subprocess.CompletedProcess(argv, 0)

        with patch.object(bootstrap.subprocess, "run", side_effect=upstream):
            bootstrap.run_upstream(self.plan, {})
        log = self.plan.state / "setup.log"
        self.assertIn(bootstrap.READY, log.read_text())
        self.assertEqual(log.stat().st_mode & 0o077, 0)


if __name__ == "__main__":
    unittest.main()
