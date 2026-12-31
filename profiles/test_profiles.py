"""Optional profile regression tests. No mounts, VM commands or network."""
from pathlib import Path
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from profile_backend import Profiles, contains, token, validate_profile


class FixtureProfiles(Profiles):
    def _environment(self, config=None):
        self.home = self.root / "home"
        self.upstream = self.root / "upstream"
        self.volume = self.root / "vault"
        self.bundle = self.root / "bundle"
        self.lima = self.volume / "lima"
        self.services = self.root / "services"
        self.tools = [Path("/usr/bin"), Path("/bin")]
        self.env = {"PATH": "/usr/bin:/bin", "AI_VAULT_RSYNC": "/usr/bin/rsync"}
        return "trusted-config"

    def _config(self):
        return self.enrolled

    def _container(self):
        return Path("/fake/container"), "cached-image"

    def _machines(self):
        return self.machines

    def _checked(self, args, **kwargs):
        self.actions.append((list(args), kwargs))
        return ""

    def _command(self, args, **kwargs):
        self.actions.append((list(args), kwargs))
        return 0, b""

    def _clone(self, plan, area):
        self.actions.append(("clone", plan.vm, area))
        row = self.create_vm(plan.vm, "Darwin" if plan.item.mode == "macos" else "Linux",
                             path=plan.item.source if plan.item.mode == "live" else None)
        from profile_backend import identity, save
        save(area / "identity.json", {
            "profile": plan.item.binding(),
            "disk": identity(self.lima / row["name"] / "disk"),
            "sourceIdentity": plan.source_identity,
        })

    def create_vm(self, name, os_name, path=None):
        cfg = {
            "vmType": "vz", "arch": "aarch64", "os": os_name,
            "networkOpts": {"hostLoopback": False}, "ssh": {"forwardAgent": False},
            "propagateProxyEnv": False,
            "portForwards": [{"ignore": True, "proto": "any", "guestPortRange": [1, 65535]}],
            "mounts": [{"location": str(path), "writable": True}] if path else [],
            "plain": os_name == "Darwin", "user": {"home": "/Users/lab"},
        }
        self.machines[name] = {"name": name, "status": "Stopped", "config": cfg}
        disk = self.lima / name
        disk.mkdir(parents=True)
        (disk / "disk").touch()
        (disk / "lima.yaml").write_text(name)
        if os_name == "Darwin":
            (disk / ".ready").touch()
        return self.machines[name]


class ProfilesTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        lab = Path(temp.name).resolve()
        config = lab / "config"
        config.mkdir(mode=0o700)
        self.project = lab / "editable"
        self.project.mkdir()
        (self.project / "check.py").write_text("print(42)")
        self.p = FixtureProfiles(config)
        self.p._environment()
        self.p.volume.mkdir()
        self.p.lima.mkdir()
        self.p.actions = []
        self.p.machines = {}
        self.p.enrolled = {"profiles": {}}
        self.argv = ["/usr/bin/python3", "-I", "check.py"]
        self.enable("empty", "ephemeral-empty", None)
        self.enable("live", "live", self.project)
        self.enable("mac", "macos", self.project)
        self.enable("throw", "ephemeral-copy", self.project)
        self.enable("quick-live", "ephemeral-live", self.project)

    def enable(self, alias, mode, directory):
        item = {"mode": mode, "argv": self.argv}
        if directory is not None:
            item["source"] = str(directory)
        self.p.enrolled["profiles"][alias] = item

    def test_disabled_by_default(self):
        self.assertEqual(Profiles(self.p.root).list_profiles(), [])
        self.assertEqual([item["alias"] for item in self.p.list_profiles()], ["empty", "live", "mac", "quick-live", "throw"])

    def test_empty_mode_is_real_argv_via_stdin(self):
        plan = self.p.plan("empty", "run")
        self.assertEqual(self.p.execute("empty", "run", plan["key"])["code"], 0)
        args, options = self.p.actions[-1]
        self.assertEqual(args[-1], "ephemeral-empty")
        self.assertEqual(options["stdin"], b"exec /usr/bin/python3 -I check.py\n")
        self.assertNotIn(str(self.project), plan["body"])

    def test_ephemeral_copy_only_exposes_mirror(self):
        (self.project / ".env").write_text("dummy")
        command = self.p._command
        def fake(args, **kwargs):
            self.assertNotEqual(kwargs["cwd"], self.project)
            self.assertFalse(contains(self.p.volume, kwargs["cwd"]))
            self.assertEqual(Path(kwargs["env"]["TMPDIR"]).parent.parent, self.p.volume)
            self.assertFalse((kwargs["cwd"] / ".env").exists())
            self.assertEqual((kwargs["cwd"] / "check.py").read_text(), "print(42)")
            return command(args, **kwargs)
        with patch.object(self.p, "_command", fake):
            plan = self.p.plan("throw", "run")
            self.p.execute("throw", "run", plan["key"])
        self.assertEqual((self.project / ".env").read_text(), "dummy")
        self.assertFalse(self.p.actions[-1][1]["cwd"].exists())

    def test_copy_scratch_collision_keeps_preexisting_directory(self):
        item = validate_profile("throw", self.p.enrolled["profiles"]["throw"])
        scratch = self.p.root / "profile-sources" / item.vm_name()
        scratch.parent.mkdir(mode=0o700)
        scratch.mkdir(mode=0o700)
        (scratch / "preserve.txt").write_text("untouched")
        with self.assertRaisesRegex(ValueError, "already in use"):
            self.p.plan("throw", "run")
        self.assertEqual((scratch / "preserve.txt").read_text(), "untouched")
        self.assertEqual(self.p.actions, [])

    def test_copy_scratch_cleans_up_after_failure(self):
        plan = self.p.plan("throw", "run")
        def fail(args, **kwargs):
            self.assertTrue((kwargs["cwd"] / "check.py").is_file())
            raise OSError("fixture failure")
        with patch.object(self.p, "_command", fail):
            with self.assertRaisesRegex(OSError, "fixture failure"):
                self.p.execute("throw", "run", plan["key"])
        self.assertEqual(list((self.p.root / "profile-sources").iterdir()), [])

    def test_legacy_copy_binding_is_preserved(self):
        self.enable("copy", "linux-copy", self.project)
        self.p.create_vm("vault-base", "Linux")
        plan = self.p.plan("copy", "run")
        self.p.execute("copy", "run", plan["key"])
        item = validate_profile("copy", self.p.enrolled["profiles"]["copy"])
        marker = self.p.lima / item.vm_name() / ".copy-source"
        marker.write_text(str(self.p.volume / "legacy"))
        self.p.machines[item.vm_name()]["status"] = "Running"
        for action in ("run", "pull"):
            with self.assertRaisesRegex(ValueError, "another source path"):
                self.p.plan("copy", action)
        self.assertIn("disk is retained", self.p.plan("copy", "stop")["body"])
        self.assertEqual(marker.read_text(), str(self.p.volume / "legacy"))

    def test_pinned_copy_receipt_validates_without_host_mirror(self):
        upstream = os.environ.get("AI_VAULT_TEST_UPSTREAM")
        if not upstream:
            self.skipTest("Set AI_VAULT_TEST_UPSTREAM for pinned copy receipt checking")
        tool = Path(upstream) / "bin/ai-vault-stage.py"
        self.enable("copy", "linux-copy", self.project)
        self.p.create_vm("vault-base", "Linux")
        plan = self.p.plan("copy", "run")
        self.p.execute("copy", "run", plan["key"])
        vm = validate_profile("copy", self.p.enrolled["profiles"]["copy"]).vm_name()
        state = self.p.lima / vm
        mirror = self.p._copy_target(vm)
        (state / ".copy-source").write_text(str(mirror) + "\n")
        (state / ".copy-generation").write_text("a" * 32)
        (state / ".copy-baseline").mkdir()
        review = "b" * 24
        stage = self.p._profile_dir(vm) / "reviews" / review
        stage.mkdir(mode=0o700)
        (stage / "files").mkdir()
        (stage / "files" / "check.py").write_text("print(43)")
        (stage / "preview.txt").write_text("allowlisted fixture change")
        cmd = [sys.executable, "-I", "-B", tool]
        subprocess.run([*cmd, "seal", stage, mirror, state], capture_output=True, check=True)
        def pinned_check(args, **kwargs):
            return subprocess.run([*cmd, *args[4:]], capture_output=True, check=True, text=True).stdout
        with patch.object(self.p, "_checked", pinned_check):
            self.assertEqual(self.p.review_path("copy", review), stage / "files")
            (stage / "files" / "check.py").write_text("changed")
            with self.assertRaises(subprocess.CalledProcessError):
                self.p.review_path("copy", review)
        self.assertFalse(mirror.exists())

    def test_unconfirmed_and_stale_approval(self):
        plan = self.p.plan("throw", "run")
        with self.assertRaises(ValueError):
            self.p.execute("throw", "run", "forged")
        (self.project / "check.py").write_text("print(13)")
        with self.assertRaisesRegex(ValueError, "changed after review"):
            self.p.execute("throw", "run", plan["key"])
        self.assertEqual(self.p.actions, [])

    def test_replaced_directory_with_identical_bytes_invalidates_review(self):
        plan = self.p.plan("throw", "run")
        self.project.rename(self.project.with_name("previous"))
        self.project.mkdir()
        (self.project / "check.py").write_text("print(42)")
        with self.assertRaises(ValueError):
            self.p.execute("throw", "run", plan["key"])
        self.assertEqual(self.p.actions, [])

    def test_live_is_explicit_and_uses_exact_enrolled_folder(self):
        self.p.create_vm("vault-base", "Linux")
        plan = self.p.plan("live", "run")
        self.assertIn("write access", plan["body"])
        self.assertEqual(self.p.execute("live", "run", plan["key"])["status"], "Finished")
        self.assertEqual(self.p.actions[0][0], "clone")
        args, options = self.p.actions[1]
        self.assertEqual(args[-5], "live-run")
        self.assertEqual(options["cwd"], self.project)

    def test_live_disallows_unsafe_sources_and_hidden_entries(self):
        self.p.create_vm("vault-base", "Linux")
        (self.project / ".env").touch()
        with self.assertRaises(ValueError):
            self.p.plan("live", "run")
        (self.project / ".env").unlink()
        (self.project / "escape").symlink_to(self.p.volume)
        with self.assertRaises(ValueError):
            self.p.plan("live", "run")

    def test_macos_copy_requires_clean_template_and_private_mirror(self):
        with self.assertRaisesRegex(ValueError, "golden template"):
            self.p.plan("mac", "run")
        self.p.create_vm("vault-base-macos", "Darwin")
        plan = self.p.plan("mac", "run")
        self.p.machines["vault-base-macos"]["config"]["mounts"] = [{"location": str(self.project)}]
        with self.assertRaises(ValueError):
            self.p.execute("mac", "run", plan["key"])
        self.p.machines["vault-base-macos"]["config"]["mounts"] = []
        self.assertEqual(self.p.execute("mac", "run", plan["key"])["status"], "Finished")
        args, options = self.p.actions[1]
        self.assertEqual(args[-5], "macos-run")
        self.assertNotEqual(options["cwd"], self.project)

    def test_foreign_vm_and_unsupported_actions_fail_closed(self):
        vm = "roamopt-" + token(["live", "live", str(self.project)])[:12]
        self.p.create_vm(vm, "Linux", path=self.project)
        with self.assertRaises(ValueError):
            self.p.plan("live", "run")
        for alias, action in (("demo", "run"), ("empty", "stop"), ("live", "pull"), ("mac", "delete")):
            with self.assertRaises(ValueError):
                self.p.plan(alias, action)

    def test_container_prerequisite_fails_before_any_attempt_to_launch(self):
        self.p._environment()
        with patch("profile_backend.shutil.which", return_value="/usr/bin/true"), \
             patch.object(self.p, "_checked", return_value="[]"):
            with self.assertRaisesRegex(ValueError, "local ai-ephemeral"):
                Profiles._container(self.p)
        self.assertEqual(self.p.actions, [])

    def test_pinned_shim_routes_to_fixed_upstream_functions(self):
        shell = self.p.upstream / "shell"
        shell.mkdir(parents=True)
        (shell / "ai-sandbox.zsh").write_text(r"""
vault() { printf '%s
' vault "$@"; }
vault-pull() { printf '%s
' pull "$@"; }
ai-tmp() { container run --rm -i ai-ephemeral bash -s; }
""")
        script = Path(__file__).parent / "action.zsh"
        env = {"PATH": "/usr/bin:/bin", "AI_VAULT_HOME": str(self.p.upstream),
               "ROAM_CONTAINER": "/bin/echo"}
        def invoke(*args, **settings):
            return subprocess.check_output(["/bin/zsh", "-f", script, *args],
                                           env={**env, **settings}).decode().splitlines()
        self.assertEqual(invoke("live-run", "roamopt-example", "/usr/bin/make", "test"),
                         ["vault", "--name", "roamopt-example", "--no-proxy", "--", "/usr/bin/make", "test"])
        self.assertEqual(invoke("macos-pull", "roamopt-example", "snapshot"),
                         ["pull", "--os", "macos", "--name", "roamopt-example", "snapshot"])
        self.assertEqual(invoke("linux-copy-run", "roamshare-example", "/usr/bin/make", "test",
                                ROAM_PROFILE_SHARED="1"),
                         ["vault", "--shared", "--name", "roamshare-example", "--copy",
                          "--no-proxy", "--", "/usr/bin/make", "test"])
        self.assertEqual(invoke("linux-copy-pull", "roamshare-example", "snapshot", ROAM_PROFILE_SHARED="1"),
                         ["pull", "--shared", "--name", "roamshare-example", "snapshot"])
        self.assertEqual(invoke("ephemeral-empty"), ["run --rm -i 127.0.0.1:1/pi-roam/ai-ephemeral:local bash -s"])
        self.assertEqual(invoke("macos-run", "roamopt-example", "/usr/bin/make", "test",
                                ROAM_PROFILE_AI="1", ROAM_PROFILE_SERVICES="sample,second",
                                ROAM_PROFILE_GITHUB="owner/repo", ROAM_PROFILE_GUARD="probe",
                                ROAM_PROFILE_SCOPES="sample,second,github"),
                         ["vault", "--os", "macos", "--name", "roamopt-example", "--copy",
                          "--service", "sample", "--service", "second", "--github", "owner/repo",
                          "--", "/bin/bash", "-c", "probe", "_", "1", "sample,second,github",
                          "/usr/bin/make", "test"])
        self.assertEqual(invoke("live-run", "roamopt-example", "/usr/bin/make", "test",
                                ROAM_PROFILE_SERVICES="sample"),
                         ["vault", "--name", "roamopt-example", "--no-proxy", "--service", "sample",
                          "--", "/usr/bin/make", "test"])

    def test_ephemeral_live_mount_is_explicit(self):
        plan = self.p.plan("quick-live", "run")
        self.assertIn("write access to the entire enrolled folder", plan["body"])
        self.p.execute("quick-live", "run", plan["key"])
        args, env = self.p.actions[-1]
        self.assertEqual(args[-1], "ephemeral-live")
        self.assertEqual(env["cwd"], self.project)

    def test_throwaway_provider_opt_in_includes_guard_and_scope(self):
        profile = self.p.enrolled["profiles"]["empty"]
        profile["aiProviders"] = True
        plan = self.p.plan("empty", "run")
        self.assertIn("may send project data and incur charges", plan["body"])
        self.p.execute("empty", "run", plan["key"])
        args, options = self.p.actions[-1]
        self.assertEqual(args[-1], "ephemeral-empty")
        self.assertEqual(options["env"]["ROAM_PROFILE_AI"], "1")
        self.assertIn(b"requested AI Vault proxy capability", options["stdin"])
        profile["services"] = ["sample"]
        with self.assertRaisesRegex(ValueError, "built-in AI providers"):
            self.p.plan("empty", "run")

    def test_service_policy_is_pinned_projected_and_user_reviewed(self):
        self.p.create_vm("vault-base", "Linux")
        selected = {"url": "https://example.invalid", "allow": ["GET /notes"]}
        config = {"sample": selected, "excluded": {"key_command": ["arbitrary"]}}
        self.p.services.write_text(json.dumps(config))
        profile = self.p.enrolled["profiles"]["live"]
        profile.update(services=["sample"], github="owner/repo",
                       rulesPin=token({"sample": selected, "github": {}}))
        validate = self.p._checked
        def checked(args, **kwargs):
            if args[-1] == self.p.upstream / "bin/ai-proxy":
                self.assertEqual(set(json.loads(kwargs["stdin"])["rules"]), {"github", "sample"})
                return '["GET /issues"]'
            return validate(args, **kwargs)
        command = self.p._command
        def run(args, **kwargs):
            rules = Path(kwargs["env"]["AI_VAULT_SERVICES"])
            self.assertNotEqual(rules, self.p.services)
            self.assertEqual(json.loads(rules.read_text()), {"github": {}, "sample": selected})
            self.assertEqual(kwargs["env"]["ROAM_PROFILE_SCOPES"], "sample,github")
            return command(args, **kwargs)
        with patch.object(self.p, "_checked", checked), patch.object(self.p, "_command", run):
            plan = self.p.plan("live", "run")
            self.assertIn("https://example.invalid · GET /notes", plan["body"])
            self.assertIn("GitHub repository owner/repo · GET /issues", plan["body"])
            self.p.execute("live", "run", plan["key"])
            config["sample"]["allow"] = ["POST /notes"]
            self.p.services.write_text(json.dumps(config))
            with self.assertRaisesRegex(ValueError, "changed after local enrollment"):
                self.p.execute("live", "run", plan["key"])
            config["sample"]["key_command"] = ["/usr/bin/false"]
            self.p.services.write_text(json.dumps(config))
            with self.assertRaisesRegex(ValueError, "enrolled password manager"):
                self.p.plan("live", "run")

    def test_guest_proxy_guard_refuses_missing_or_noncapability_values(self):
        script = Path(__file__).with_name("guest-proxy.sh")
        capability = "ai_cap_" + "a" * 48
        env = {"PATH": "/usr/bin:/bin"}
        def guarded(providers, scopes, **values):
            return subprocess.run(["/bin/bash", script, providers, scopes, "/bin/echo", "ran"],
                                  env={**env, **values}, capture_output=True)
        self.assertEqual(guarded("1", "").returncode, 78)
        for bad_key in ("a-key", "ai_cap_a", "ai_cap_" + "z" * 48):
            self.assertEqual(guarded("1", "", OPENAI_API_KEY=bad_key,
                                     OPENAI_BASE_URL="http://127.0.0.1:19001/openai/v1").returncode, 78)
        values = {"OPENAI_API_KEY": capability, "OPENAI_BASE_URL": "http://127.0.0.1:19001/openai/v1",
                  "AI_VAULT_TOKEN": capability, "AI_VAULT_SAMPLE_RULES_URL": "http://127.0.0.1:19001/sample-rules"}
        allowed = guarded("1", "sample-rules", **values)
        self.assertEqual((allowed.returncode, allowed.stdout, allowed.stderr), (0, b"ran\n", b""))
        missing = guarded("1", "sample-rules,github", **values)
        self.assertEqual((missing.returncode, missing.stdout), (78, b""))
        self.assertNotIn(capability.encode(), missing.stderr)

    def test_actual_upstream_validator_without_credentials(self):
        provided = os.environ.get("AI_VAULT_TEST_UPSTREAM")
        if not provided:
            self.skipTest("Set AI_VAULT_TEST_UPSTREAM for the pinned parser check")
        self.p.upstream = Path(provided).resolve()
        item = validate_profile("real", {"mode": "live", "source": str(self.project),
                                          "services": ["demo"], "github": "owner/repo", "argv": self.argv})
        self.p.services.write_text(json.dumps({"demo": {"url": "https://example.invalid/api", "allow": ["GET /notes/*"]}}))
        def actual(args, **kwargs):
            result = subprocess.run(args, env={"PATH": "/usr/bin:/bin"}, input=kwargs["stdin"], capture_output=True)
            if result.returncode:
                raise ValueError("AI Vault profile prerequisite failed")
            return result.stdout.decode()
        with patch.object(self.p, "_checked", actual):
            rules, scope = self.p._proxy_rules(item, enrollment=True)
            self.assertEqual(set(rules), {"demo", "github"})
            self.assertIn("https://example.invalid/api · GET /notes/*", "\n".join(scope))
            self.p.services.write_text(json.dumps({"demo": {"url": "http://example.invalid", "allow": ["GET /notes"]}}))
            with self.assertRaisesRegex(ValueError, "prerequisite failed"):
                self.p._proxy_rules(item, enrollment=True)

    def test_actual_upstream_shell_routes_to_expected_guest_commands(self):
        provided = os.environ.get("AI_VAULT_TEST_UPSTREAM")
        if not provided:
            self.skipTest("Set AI_VAULT_TEST_UPSTREAM for the pinned shell check")
        upstream = self.p.upstream
        volume = self.p.volume
        tools = self.p.root / "tools"
        tools.mkdir()
        (upstream / "shell").mkdir(parents=True)
        shutil.copyfile(Path(provided) / "shell/ai-sandbox.zsh", upstream / "shell/ai-sandbox.zsh")
        (upstream / "bin").mkdir()
        def helper(path, text):
            path.write_text("#!/bin/sh\n" + text)
            path.chmod(0o700)
        helper(upstream / "bin" / "ai-sandbox", """
case "$1" in
  check-lima|check-rsync) exit 0 ;;
  git-fingerprint) printf "%s\n" "clean" ;;
  *) exit 91 ;;
esac
""")
        helper(tools / "sysctl", "printf '%s\n' 17179869184")
        helper(tools / "limactl", """
case "$*" in
  'list -q') printf '%s\n' roamopt-example ;;
  'list -f {{.Status}} roamopt-example') printf '%s\n' Running ;;
  'list --json roamopt-example') cat "$FIXTURE_ROW" ;;
  'shell '*) printf 'GUEST %s\n' "$@" ;;
  *) exit 91 ;;
esac
""")
        lima = volume / "lima"
        (lima / "roamopt-example").mkdir()
        data = {"config": {"os": "Linux", "vmType": "vz", "networkOpts": {"hostLoopback": False},
                           "mounts": [{"location": str(self.project), "writable": True}]}}
        row = self.p.root / "fixture.json"
        row.write_text(json.dumps(data))
        home = self.p.root / "fake-home"
        home.mkdir()
        env = {"HOME": str(home), "PATH": str(tools) + ":/usr/bin:/bin",
               "AI_VAULT_HOME": str(upstream), "AI_VAULT_VOL": str(volume),
               "AI_VAULT_LIMA": str(lima), "AI_VAULT_ACTIVITY": "off",
               "AI_VAULT_SETTINGS": str(self.p.root / "fixture-settings.json"),
               "FIXTURE_ROW": str(row), "ROAM_CONTAINER": "/bin/echo"}
        script = Path(__file__).with_name("action.zsh")
        def run(*args, **settings):
            p = subprocess.run(["/bin/zsh", "-f", script, *args], cwd=self.project,
                               env={**env, **settings}, capture_output=True, check=True)
            return p.stdout.decode()
        output = run("live-run", "roamopt-example", "/usr/bin/make", "test")
        self.assertIn("GUEST " + str(self.project), output)
        self.assertIn("GUEST /usr/bin/make", output)
        self.assertIn("GUEST roamopt-example", run("live-run", "roamopt-example", "/usr/bin/make", "test",
                                                  ROAM_PROFILE_SHARED="1"))
        data["config"].update(mounts=[])
        row.write_text(json.dumps(data))
        (lima / "roamopt-example" / ".copy-source").write_text(str(self.project))
        output = run("linux-copy-run", "roamopt-example", "/usr/bin/make", "test", ROAM_PROFILE_SHARED="1")
        self.assertIn("GUEST /workspace", output)
        self.assertIn("GUEST roamopt-example", output)
        if "host isolation guardrail" in (upstream / "shell/ai-sandbox.zsh").read_text():
            for args in (("linux-copy-run", "roamopt-example", "/usr/bin/make", "test"),
                         ("linux-copy-pull", "roamopt-example", self.p.root / "unused-stage"),
                         ("ephemeral-copy",)):
                result = subprocess.run(["/bin/zsh", "-f", script, *args], cwd=lima, env=env,
                                        capture_output=True, text=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("host isolation guardrail", result.stderr)
                self.assertNotIn("GUEST", result.stdout)
        data["config"].update(os="Darwin", plain=True, user={"home": "/Users/lab"}, mounts=[])
        row.write_text(json.dumps(data))
        (lima / "roamopt-example" / ".copy-source").write_text(str(self.project))
        (lima / "roamopt-example" / ".copy-workspace").write_text("/Users/lab/workspace")
        output = run("macos-run", "roamopt-example", "/usr/bin/make", "test")
        self.assertIn("GUEST /Users/lab/workspace", output)
        self.assertIn("GUEST zsh", output)
        self.assertIn('GUEST exec "$@"', output)
        output = run("ephemeral-live")
        self.assertIn("run --rm -i", output)
        self.assertIn(str(self.project) + ":/workspace", output)
        self.assertIn("127.0.0.1:1/pi-roam/ai-ephemeral:local bash -s", output)

    def test_bounded_subprocess_capture(self):
        self.p._environment()
        self.assertEqual(Profiles._command(self.p, ["/bin/echo", "ok"]), (0, b"ok\n"))
        with self.assertRaises(TimeoutError):
            Profiles._command(self.p, ["/usr/bin/yes"], timeout=0)

    def test_shell_and_unenrolled_argv_are_refused(self):
        for argv in [[], ["/bin/zsh", "-c", "ls"], ["/usr/bin/python3", "-c", "print(1)"],
                     ["/usr/bin/make", "test;open"]]:
            with self.assertRaises(ValueError):
                validate_profile("x", {"mode": "ephemeral-empty", "argv": argv})


if __name__ == "__main__":
    unittest.main()
