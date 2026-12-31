"""Fixture-only coverage of Linux shared and independent named Roam profiles."""

from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from profile_backend import read, save, token, validate_profile, enroll, Profiles, GIT_FINGERPRINT
from tree import manifest, materialize, scan
from test_profiles import FixtureProfiles


class NamedProfilesTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.work = Path(folder.name).resolve()
        config = self.work / "config"
        config.mkdir(mode=0o700)
        self.source = self.work / "project"
        self.source.mkdir()
        (self.source / "run.py").write_text("print(42)")
        self.host = FixtureProfiles(config)
        self.host._environment()
        self.host.volume.mkdir()
        self.host.lima.mkdir()
        self.host.actions = []
        self.host.machines = {}
        self.host.enrolled = {"profiles": {}}
        self.host.create_vm("vault-base", "Linux")

    def profile(self, alias, mode="live", source=None, **options):
        self.host.enrolled["profiles"][alias] = {
            "mode": mode,
            "source": str(source or self.source),
            "argv": ["/usr/bin/python3", "-I", "run.py"],
            **options,
        }

    def run_profile(self, alias):
        req = self.host.plan(alias, "run")
        return self.host.execute(alias, "run", req["key"])

    def test_legacy_binding_digest_is_unchanged(self):
        self.profile("previous")
        item = self.host._profiles(self.host.enrolled)["previous"]
        given = list(item._replace(source=str(item.source)))[:-4]
        self.assertEqual(item.binding(), token(given))
        self.assertTrue(item.vm_name().startswith("roamopt-"))

    def test_shared_aliases_reuse_exactly_one_clone_and_private_binding(self):
        self.profile("review", sharedVm="team")
        self.profile("check", sharedVm="team")
        req = self.host.plan("review", "run")
        self.assertIn("Shared VM roamshare-team", req["body"])
        self.assertNotIn(str(self.source), req["body"])
        self.run_profile("review")
        self.run_profile("check")
        clones = [a[1] for a in self.host.actions if a[0] == "clone"]
        self.assertEqual(clones, ["roamshare-team"])
        self.assertEqual({row["scope"] for row in self.host.list_profiles()}, {"shared"})
        self.assertEqual({row["vm"] for row in self.host.list_profiles()}, {"roamshare-team"})
        command, args = self.host.actions[-1]
        self.assertEqual(command[-5:-3], ["live-run", "roamshare-team"])
        self.assertEqual(args["env"]["ROAM_PROFILE_SHARED"], "1")

    def test_cross_source_and_mixed_shared_access_fail_before_clone(self):
        self.profile("review", sharedVm="team")
        other = self.work / "other-project"
        other.mkdir()
        self.profile("other", source=other, sharedVm="team")
        with self.assertRaisesRegex(ValueError, "same exact project"):
            self.host.plan("review", "run")
        self.profile("other", mode="linux-copy", sharedVm="team")
        with self.assertRaisesRegex(ValueError, "same exact project"):
            self.host.plan("review", "run")
        self.assertEqual(self.host.actions, [])

    def test_shared_source_inode_cannot_be_reassigned_to_another_project(self):
        self.profile("review", sharedVm="team")
        self.run_profile("review")
        self.source.rename(self.source.with_name("previous"))
        self.source.mkdir()
        (self.source / "run.py").write_text("print(42)")
        with self.assertRaisesRegex(ValueError, "replaced after binding"):
            self.host.plan("review", "run")

    def test_second_named_vms_from_one_project_use_distinct_storage(self):
        self.profile("review", vmName="review")
        self.profile("check", vmName="check")
        self.run_profile("review")
        self.run_profile("check")
        self.assertEqual([a[1] for a in self.host.actions if a[0] == "clone"],
                         ["roamname-review", "roamname-check"])
        reviews = self.host.volume / "roam-profiles"
        self.assertNotEqual(read(reviews / "roamname-review/identity.json")["disk"],
                            read(reviews / "roamname-check/identity.json")["disk"])
        self.assertEqual({row["scope"] for row in self.host.list_profiles()}, {"second"})
        self.profile("duplicate", vmName="review")
        with self.assertRaises(ValueError):
            self.host.plan("duplicate", "run")

    def test_shared_copy_pull_targets_exact_owner_slot(self):
        self.profile("review", mode="linux-copy", sharedVm="team")
        self.profile("check", mode="linux-copy", sharedVm="team")
        self.run_profile("review")
        vm = "roamshare-team"
        self.host.machines[vm]["status"] = "Running"
        (self.host.lima / vm / ".copy-generation").write_text("example-generation")
        summary = self.host.plan("check", "pull")
        self.assertIn("Stage a checked snapshot", summary["body"])
        call = self.host._checked
        def stage(args, **kwargs):
            if args[-3:-1] == ["linux-copy-pull", vm]:
                args[-1].mkdir(mode=0o700)
                self.assertEqual(kwargs["env"]["ROAM_PROFILE_SHARED"], "1")
                self.assertNotEqual(kwargs["cwd"], self.source)
                self.host.actions.append((args, kwargs))
                return ""
            if args[0] == "python3":
                return str(self.host.lima / vm)
            return call(args, **kwargs)
        with patch.object(self.host, "_checked", stage):
            result = self.host.execute("check", "pull", summary["key"])
            self.assertEqual(result["status"], "Staged")
            self.assertEqual(self.host.review_path("review", result["review"]).name, "files")

    def approve_networkx_size_fixture(self):
        for number in range(582):
            (self.source / f"public{number:04d}.py").write_text("# public source fixture")
        self.host.public_projects = {
            "netgraph": {"source": str(self.source), "chatgptRelay": True,
                         "publicTree": token(manifest(scan(self.source, source=True)))}
        }
        return self.host.public_projects["netgraph"]["publicTree"]

    def test_public_583_file_enrollment_matches_exact_prior_policy(self):
        pin = self.approve_networkx_size_fixture()
        (self.host.upstream / "bin").mkdir(parents=True)
        (self.host.upstream / GIT_FINGERPRINT).write_text("fixture provenance")
        save(self.host.root / "vault.json", {"upstream": str(self.host.upstream),
                                             "projects": self.host.public_projects})
        def offline_environment(profiles, config=None):
            for field in ("home", "upstream", "volume", "bundle", "services", "tools", "env", "public_projects"):
                setattr(profiles, field, getattr(self.host, field))
            return "fixture"
        def add(alias, **opts):
            return enroll(self.host.root, alias, "linux-copy", self.source,
                          ["/usr/bin/python3", "-I", "run.py"], **opts)
        with patch.object(Profiles, "_environment", offline_environment):
            with self.assertRaisesRegex(ValueError, "up to 256"):
                add("ordinary")
            with self.assertRaisesRegex(ValueError, "existing owner-approved"):
                add("unknown", public_project="never-enrolled")
            add("netgraph-review", public_project="netgraph", vm_name="nx-review")
        approved = read(self.host.root / "profiles.json")["profiles"]["netgraph-review"]
        self.assertEqual((approved["publicProject"], approved["publicTree"]), ("netgraph", pin))
        self.host.enrolled["profiles"]["netgraph-review"] = approved
        plan = self.host.plan("netgraph-review", "run")
        self.assertIn("583 files", plan["body"])
        self.assertIn(pin, plan["body"])
        (self.source / "public0001.py").write_text("changed after approval")
        with self.assertRaisesRegex(ValueError, "files changed"):
            self.host.execute("netgraph-review", "run", plan["key"])
        self.assertEqual(self.host.actions, [])

    def test_public_run_and_pull_revalidate_policy_and_stage_limits(self):
        pin = self.approve_networkx_size_fixture()
        self.profile("netgraph-review", mode="linux-copy", vmName="nx-review",
                     publicProject="netgraph", publicTree=pin)
        self.assertEqual(self.run_profile("netgraph-review")["code"], 0)
        vm = "roamname-nx-review"
        self.host.machines[vm]["status"] = "Running"
        (self.host.lima / vm / ".copy-generation").write_text("approved-generation")
        request = self.host.plan("netgraph-review", "pull")
        self.host.public_projects["netgraph"]["chatgptRelay"] = False
        with self.assertRaisesRegex(ValueError, "prior public project enrollment"):
            self.host.execute("netgraph-review", "pull", request["key"])
        self.host.public_projects["netgraph"]["chatgptRelay"] = True

        def stage(args, **kwargs):
            if args[-3:-1] == ["linux-copy-pull", vm]:
                args[-1].mkdir(mode=0o700)
                source = scan(self.source)
                source["new.py"] = "# approved review can contain guest changes"
                materialize(args[-1] / "files", source)
                return ""
            if args[0] == "python3":
                return str(self.host.lima / vm)
            self.fail("Unexpected command")
        with patch.object(self.host, "_checked", stage):
            result = self.host.execute("netgraph-review", "pull", request["key"])
            reviewed = self.host.review_path("netgraph-review", result["review"])
            self.assertEqual(len(scan(reviewed)), 584)
            (reviewed / "bad.py").symlink_to(self.source / "run.py")
            with self.assertRaises(ValueError):
                self.host.review_path("netgraph-review", result["review"])

    def test_foreign_vm_and_incompatible_names_refused(self):
        self.profile("review", sharedVm="team")
        self.host.create_vm("roamshare-team", "Linux", path=self.source)
        with self.assertRaises(ValueError):
            self.host.plan("review", "run")
        for options in ({"vmName": "a", "sharedVm": "b"}, {"vmName": "../x"},
                        {"sharedVm": "a" * 15}, {"vmName": "base", "mode": "macos"}):
            spec = {"source": str(self.source), "mode": "live", "argv": ["/usr/bin/python3", "-V"], **options}
            with self.assertRaises(ValueError):
                validate_profile("test", spec)


if __name__ == "__main__":
    unittest.main()
