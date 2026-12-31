"""Check that new-copy enrollment leaves the previous VM and review files intact."""

from contextlib import contextmanager
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

PLUGIN = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PLUGIN / "backend"))
import refresh
from engine import digest, manifest, read, save, scan


class Refresh(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="roam-copy-trial-")
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name).resolve()
        config_root = self.root / "config"
        volume = self.root / "lab"
        source = self.root / "source"
        lima = volume / "lima"
        vm = "roam-aabbccddeeff12"
        instance = lima / vm
        template = lima / "vault-base"
        archive = volume / "roam" / vm
        mirror = archive / "source"
        reviews = archive / "reviews"
        baseline = instance / ".copy-baseline"
        for path in (config_root, source, instance, template, archive, mirror, baseline, reviews):
            path.mkdir(parents=True, mode=0o700)
        for directory in (instance, template):
            (directory / "disk").write_text("mock disk for " + directory.name)
            (directory / "lima.yaml").write_text("vmType: vz\n")
        for directory in (mirror, baseline):
            (directory / "activity.py").write_text("print('old copy')\n")
        (source / "activity.py").write_text("print('new public source')\n")
        (reviews / "snapshot.json").write_text('{"reviewed":true}\n')
        self.record = archive / "manifest.json"
        save(self.record, {"vm": vm, "disk": (instance / "disk").stat().st_ino,
                           "config": digest((instance / "lima.yaml").read_bytes()),
                           "base": manifest(scan(baseline)), "generation": "old-generation"})
        self.project = {"source": str(source), "test": ["/usr/bin/python3", "-I", "-B", "activity.py"],
                        "providers": True, "agent": "provider", "provider": "openai",
                        "model": "example", "command": "network",
                        "chatgptRelay": True, "service": "case-fixture"}
        self.settings = {"projects": {"original": self.project}, "base": "vault-base"}
        save(config_root / "vault.json", self.settings)
        self.states = {vm: {"status": "Stopped"}, "vault-base": {"name": "vault-base", "status": "Stopped",
            "config": {"os": "Linux", "arch": "aarch64", "vmType": "vz", "networkOpts": {"hostLoopback": False}}}}
        self.vm = vm
        self.engine = SimpleNamespace(root=config_root, vol=volume, lima=lima, source=source, vmstate=instance,
            store=archive, stage=reviews, mirror=mirror, record=self.record, alias="original",
            vm=vm, c=self.settings, project=self.project, argv=self.project["test"], base="vault-base",
            generation=lambda: "old-generation", status=lambda: {"state": self.states[vm]["status"]},
            machines=lambda: self.states.copy(), run=self.fail)
        self.config = config_root / "vault.json"
        self.previous = self.retain()

    def retain(self):
        retained = (self.engine.vmstate, self.engine.store, self.engine.lima / "vault-base")
        return {(root.name, str(file.relative_to(root))): (file.stat().st_ino, file.read_bytes())
                for root in retained for file in root.rglob("*") if file.is_file()}

    @contextmanager
    def candidate(self, during=None):
        def check(root, alias):
            self.assertTrue(root.is_relative_to(self.engine.root) and root != self.engine.root)
            config = read(root / "vault.json")
            self.assertIn(alias, config["projects"])
            self.assertEqual(config["projects"]["original"], self.project)
            if during:
                during()
            vm = "roam-" + digest((alias + "\n" + self.project["source"]).encode())[:14]
            return SimpleNamespace(vm=vm, status=lambda: {"state": "New"})
        with patch.object(refresh, "Engine", side_effect=check):
            yield

    def test_enrolls_new_alias_with_no_inherited_privileges(self):
        planned = refresh.plan(self.engine, "new-copy")
        self.assertIn("activity.py", planned["body"])
        self.assertIn(self.vm, planned["body"])
        self.assertIn("prior grants", planned["body"])
        self.assertNotIn(str(self.engine.source), planned["body"])
        self.assertEqual(self.retain(), self.previous)
        self.assertEqual(read(self.config), self.settings)
        with self.candidate():
            result = refresh.execute(self.engine, "new-copy", planned["key"])
        self.assertEqual(result["alias"], "new-copy")
        self.assertEqual(result["vm"], planned["vm"])
        self.assertEqual(self.retain(), self.previous)
        self.assertEqual(self.engine.source.joinpath("activity.py").read_text(), "print('new public source')\n")
        current = read(self.config)["projects"]
        self.assertEqual(current["original"], self.project)
        self.assertEqual(current["new-copy"], {
            "source": str(self.engine.source), "test": self.project["test"], "providers": False,
            "agent": "off", "provider": None, "model": None, "command": "off",
        })
        self.assertFalse((self.engine.lima / result["vm"]).exists())
        self.assertFalse((self.engine.vol / "roam" / result["vm"]).exists())
        self.assertEqual(list(self.engine.root.iterdir()), [self.config])

    def test_rejects_old_invalid_and_occupied_names(self):
        for alias in ("original", "bad/path", "UPPERCASE", "x" * 32, "-flag", None):
            with self.subTest(alias=alias), self.assertRaises(ValueError):
                refresh.plan(self.engine, alias)
        planned = refresh.plan(self.engine, "new-copy")
        (self.engine.lima / planned["vm"]).mkdir()
        with self.assertRaisesRegex(ValueError, "already in use"):
            refresh.execute(self.engine, "new-copy", planned["key"])
        with self.assertRaisesRegex(ValueError, "already in use"):
            refresh.plan(self.engine, "new-copy")

    def test_refuses_running_or_changed_previous_vm(self):
        self.states[self.vm]["status"] = "Running"
        with self.assertRaisesRegex(ValueError, "Stop the previous VM"):
            refresh.plan(self.engine, "new-copy")
        self.states[self.vm]["status"] = "Stopped"
        planned = refresh.plan(self.engine, "new-copy")
        old_disk = self.engine.vmstate / "disk"
        old_disk.rename(old_disk.with_suffix(".bak"))
        old_disk.write_text("replacement")
        with self.assertRaisesRegex(ValueError, "identity changed"):
            refresh.execute(self.engine, "new-copy", planned["key"])
        self.assertEqual(read(self.config), self.settings)

    def test_rejects_stale_approval_when_source_changes(self):
        planned = refresh.plan(self.engine, "new-copy")
        (self.engine.source / "activity.py").write_text("changed after owner review")
        with self.assertRaisesRegex(ValueError, "approved copy enrollment changed"):
            refresh.execute(self.engine, "new-copy", planned["key"])
        self.assertEqual(read(self.config), self.settings)

    def test_rechecks_source_after_candidate_validation(self):
        planned = refresh.plan(self.engine, "new-copy")
        with self.candidate(lambda: (self.engine.source / "activity.py").write_text("concurrent change")):
            with self.assertRaisesRegex(ValueError, "changed before enrollment"):
                refresh.execute(self.engine, "new-copy", planned["key"])
        self.assertEqual(self.retain(), self.previous)
        self.assertEqual(read(self.config), self.settings)

    def test_refuses_drifted_old_baseline_and_a_new_mount(self):
        baseline = self.engine.vmstate / ".copy-baseline/activity.py"
        baseline.write_text("drifted archive")
        with self.assertRaisesRegex(ValueError, "baseline has changed"):
            refresh.plan(self.engine, "new-copy")
        baseline.write_text("print('old copy')\n")
        self.states["vault-base"]["config"]["mounts"] = [{"location": "/unapproved"}]
        with self.assertRaises(ValueError):
            refresh.plan(self.engine, "new-copy")

    def test_refuses_changed_configuration_and_reused_approval(self):
        planned = refresh.plan(self.engine, "new-copy")
        edited = {**self.settings, "extra-setting": "changed"}
        save(self.config, edited)
        with self.assertRaisesRegex(ValueError, "Project enrollment changed"):
            refresh.execute(self.engine, "new-copy", planned["key"])
        save(self.config, self.settings)
        # Replacing the config file also invalidates the approval identity.
        with self.assertRaisesRegex(ValueError, "approved copy enrollment changed"):
            refresh.execute(self.engine, "new-copy", planned["key"])
        new_plan = refresh.plan(self.engine, "new-copy")
        with self.candidate():
            refresh.execute(self.engine, "new-copy", new_plan["key"])
        with self.assertRaises(ValueError):
            refresh.execute(self.engine, "new-copy", new_plan["key"])


if __name__ == "__main__":
    unittest.main()
