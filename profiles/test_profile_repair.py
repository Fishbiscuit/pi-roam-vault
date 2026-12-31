"""Offline recovery fixtures. No VM, credential store, or network is contacted."""

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_profiles import FixtureProfiles


class ProfileRepairTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name).resolve()
        cfg = self.work / "config"
        cfg.mkdir(mode=0o700)
        self.source = self.work / "disposable"
        self.source.mkdir(mode=0o700)
        (self.source / "test.py").write_text("print(1)")
        self.host = FixtureProfiles(cfg)
        self.host._environment()
        self.host.volume.mkdir(mode=0o700)
        self.host.lima.mkdir(mode=0o700)
        self.host.actions = []
        self.host.machines = {}
        self.host.enrolled = {"profiles": {}}
        self.host.create_vm("vault-base", "Linux")

    def register(self, alias, mode, options):
        self.host.enrolled["profiles"][alias] = {"mode": mode, "source": str(self.source),
                                                 "argv": ["/usr/bin/python3", "-I", "test.py"], **options}

    def launch(self, alias):
        item = self.host._profiles(self.host.enrolled)[alias]
        planned = self.host.plan(alias, "run")
        self.host.execute(alias, "run", planned["key"])
        vm = item.vm_name()
        entry = self.host.lima / vm
        entry.chmod(0o700)
        (entry / "boot-session.tmp").write_text("fixture boot session")
        self.host.machines[vm]["status"] = "Broken"
        self.host.actions.clear()
        return vm, entry

    def test_exact_named_and_shared_linux_targets_keep_disks(self):
        for alias, mode, options in (("named", "linux-copy", {"vmName": "named"}),
                                     ("shared", "live", {"sharedVm": "team"})):
            self.register(alias, mode, options)
            vm, folder = self.launch(alias)
            disk = folder / "disk"
            disk.write_bytes(b"retained disk")
            inode = disk.stat().st_ino
            plan = self.host.plan(alias, "repair")
            self.assertIn(vm, plan["body"])
            self.assertIn("force-stop only", plan["body"])
            self.assertNotIn(str(self.source), plan["body"])

            def stop(args, **kwargs):
                self.assertEqual(args[-2:], [mode + "-repair", vm])
                self.assertNotIn("ROAM_PROFILE_GUARD", kwargs["env"])
                self.host.machines[vm]["status"] = "Stopped"
                (folder / "boot-session.tmp").unlink()
                return ""

            with patch.object(self.host, "_checked", stop):
                result = self.host.execute(alias, "repair", plan["key"])
                self.assertEqual(result["status"], "Stopped")
                self.assertEqual((disk.stat().st_ino, disk.read_bytes()), (inode, b"retained disk"))
                with self.assertRaises(ValueError):
                    self.host.execute(alias, "repair", plan["key"])

    def test_state_and_parsed_rules_change_invalidate_approval(self):
        self.register("named", "linux-copy", {"vmName": "named"})
        vm, folder = self.launch("named")
        plan = self.host.plan("named", "repair")
        self.host.machines[vm]["status"] = "Running"
        with self.assertRaisesRegex(ValueError, "exact enrolled"):
            self.host.execute("named", "repair", plan["key"])
        self.host.machines[vm]["status"] = "Broken"
        self.host.machines[vm]["config"]["user"]["home"] = "/home/other"
        with self.assertRaisesRegex(ValueError, "changed after review"):
            self.host.execute("named", "repair", plan["key"])
        self.host.machines[vm]["config"]["user"]["home"] = "/Users/lab"
        (folder / "lima.yaml").write_text("config changed on disk")
        with self.assertRaisesRegex(ValueError, "changed after review"):
            self.host.execute("named", "repair", plan["key"])
        self.assertEqual(self.host.actions, [])

    def test_boot_disk_and_service_rule_changes_block_repair(self):
        self.register("shared", "live", {"sharedVm": "team"})
        vm, entry = self.launch("shared")
        with patch.object(self.host, "_proxy_rules", return_value=({"docs": {"allow": ["GET /a"]}}, [])) as rules:
            plan = self.host.plan("shared", "repair")
            rules.return_value = ({"docs": {"allow": ["GET /b"]}}, [])
            with self.assertRaisesRegex(ValueError, "changed after review"):
                self.host.execute("shared", "repair", plan["key"])
        plan = self.host.plan("shared", "repair")
        (entry / "boot-session.tmp").write_text("different boot")
        with self.assertRaisesRegex(ValueError, "changed after review"):
            self.host.execute("shared", "repair", plan["key"])
        (entry / "disk").rename(entry / "previous-disk")
        (entry / "disk").touch()
        with self.assertRaisesRegex(ValueError, "different disk"):
            self.host.plan("shared", "repair")
        self.assertEqual(self.host.actions, [])

    def test_foreign_macos_and_throwaway_targets_are_refused(self):
        self.register("named", "linux-copy", {"vmName": "named"})
        self.host.create_vm("roamname-named", "Linux")["status"] = "Broken"
        with self.assertRaises(ValueError):
            self.host.plan("named", "repair")
        for mode in ("macos", "ephemeral-live"):
            self.register("other", mode, {})
            with self.assertRaises(ValueError):
                self.host.plan("other", "repair")
        self.assertEqual(self.host.actions, [])

    def test_list_only_offers_repair_for_verified_broken_targets(self):
        self.register("named", "linux-copy", {"vmName": "named"})
        vm, _ = self.launch("named")
        self.assertNotIn("repairAvailable", self.host.list_profiles()[0])
        self.assertIs(self.host.list_profiles(inspect=True)[0]["repairAvailable"], True)
        for missing in (FileNotFoundError("missing local dependency"), ValueError("locked volume")):
            with patch.object(self.host, "_environment", side_effect=missing):
                row = self.host.list_profiles(inspect=True)[0]
                self.assertEqual(row["alias"], "named")
                self.assertIs(row["repairAvailable"], False)
        self.host.machines[vm]["status"] = "Running"
        self.assertIs(self.host.list_profiles(inspect=True)[0]["repairAvailable"], False)
        self.host.machines[vm]["status"] = "Broken"
        self.host.machines[vm]["config"]["ssh"]["forwardAgent"] = True
        self.assertIs(self.host.list_profiles(inspect=True)[0]["repairAvailable"], False)
        self.assertEqual(self.host.actions, [])

    def test_postcondition_detects_replaced_disk_after_force_stop(self):
        self.register("named", "linux-copy", {"vmName": "named"})
        vm, path = self.launch("named")
        plan = self.host.plan("named", "repair")
        def invalid_stop(*args, **kwargs):
            self.host.machines[vm]["status"] = "Stopped"
            (path / "disk").rename(path / "preserve-original")
            (path / "disk").touch()
            return ""
        with patch.object(self.host, "_checked", invalid_stop):
            with self.assertRaisesRegex(ValueError, "different disk"):
                self.host.execute("named", "repair", plan["key"])

    def test_reads_real_upstream_repair_with_fake_lima(self):
        upstream = os.environ.get("AI_VAULT_TEST_UPSTREAM")
        if not upstream:
            self.skipTest("Set AI_VAULT_TEST_UPSTREAM for the pinned repair script check")
        src = self.work / "upstream"
        (src / "shell").mkdir(parents=True)
        shutil.copyfile(Path(upstream) / "shell/ai-sandbox.zsh", src / "shell/ai-sandbox.zsh")
        tools = self.work / "tools"
        tools.mkdir()
        target = "roamshare-team"
        state = self.work / "state"
        witness = self.work / "witness"
        state.write_text("Broken")
        lima = tools / "limactl"
        lima.write_text("""#!/bin/sh
if [ "$*" = "list -q" ]; then
    printf '%s\n' roamshare-team untouched
elif [ "$*" = "list -f {{.Status}} roamshare-team" ]; then
    cat "$FIXTURE_STATE"
elif [ "$*" = "stop --force roamshare-team" ]; then
    printf '%s\n' "$*" >> "$FIXTURE_WITNESS"
    printf '%s' Stopped > "$FIXTURE_STATE"
else
    exit 91
fi
""")
        lima.chmod(0o700)
        env = {"HOME": str(self.work), "PATH": str(tools) + ":/usr/bin:/bin:/usr/sbin",
               "AI_VAULT_HOME": str(src), "AI_VAULT_VOL": str(self.host.volume),
               "AI_VAULT_LIMA": str(self.host.lima), "FIXTURE_STATE": str(state),
               "FIXTURE_WITNESS": str(witness)}
        script = Path(__file__).with_name("action.zsh")
        args = ["/bin/zsh", "-f", script, "linux-copy-repair", target]
        subprocess.run(args, env=env, cwd=self.work, capture_output=True, check=True)
        self.assertEqual(witness.read_text().splitlines(), ["stop --force " + target])
        self.assertEqual(state.read_text(), "Stopped")
        retry = subprocess.run(args, env=env, cwd=self.work, capture_output=True)
        self.assertNotEqual(retry.returncode, 0)
        self.assertEqual(len(witness.read_text().splitlines()), 1)

if __name__ == "__main__":
    unittest.main()
