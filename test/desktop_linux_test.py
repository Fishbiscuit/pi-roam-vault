"""Verify exact-scope Linux dialogs against pinned upstream Actions, with every native call mocked."""
import json
import os
import shlex
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

PLUGIN = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PLUGIN / "backend"))
import desktop
from desktop import approved_target, choices, load, request


class LinuxDesktop(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        upstream = os.environ.get("AI_VAULT_TEST_UPSTREAM")
        if not upstream:
            raise unittest.SkipTest("Set AI_VAULT_TEST_UPSTREAM to the pinned local AI Vault checkout")
        cls.source = Path(upstream).resolve()
        pins = {}
        for pin_file in ("upstream.json", "desktop.json"):
            pins.update(json.loads((PLUGIN / pin_file).read_text()))
        with patch.dict(sys.modules):
            load(cls.source, "ai_vault_activity", pins["bin/ai_vault_activity.py"])
            cls.upstream = load(cls.source, "ai_vault_actions", pins["bin/ai_vault_actions.py"])

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        path = Path(temporary.name).resolve()
        self.engine = SimpleNamespace(src=self.source, vol=path / "volume", root=path / "config user's",
                                      lima=path / "vms", image=path / "bundle",
                                      vm="roam-test", machines=lambda: self.rows.copy(),
                                      env={"PATH": str(path / "tools") + ":/usr/bin:/bin"},
                                      run=self.run_fixture)
        self.engine.lima.mkdir()
        self.engine.vol.mkdir()
        self.engine.root.mkdir(mode=0o700)
        self.folder = path / "selected-folder"
        self.folder.mkdir()
        self.rows = {}
        self.dialogs = []
        self.commands = []
        self.enter = "project-sample"
        self.on_confirmation = lambda: None
        self.cancel = False
        self.closed = False
        self.container_probe = patch.object(desktop, "container_identity", return_value=None)
        self.addCleanup(self.container_probe.stop)
        self.container = self.container_probe.start()
        case = self
        native = self.upstream

        class MockActions(native.Actions):
            def _ask(self, script, *text):
                case.dialogs.append((script, text[0]))
                if script == native.ASK_TEXT:
                    return case.enter
                if script == native.ASK_FOLDER:
                    return str(case.folder)
                if script == native.CONFIRM:
                    if case.cancel:
                        raise native.Cancelled()
                    case.on_confirmation()
                    return ""
                raise AssertionError("Unexpected native dialog")

            def _shell(self, *words, failed):
                raise AssertionError("Linux lifecycle must use the checked engine environment")

            def _run(self, *args, **kwargs):
                raise AssertionError("Native commands must remain mocked")

            def close(self):
                super().close()
                case.closed = True

        self.module = SimpleNamespace(Actions=MockActions, ASK_TEXT=native.ASK_TEXT,
                                      ASK_FOLDER=native.ASK_FOLDER, CONFIRM=native.CONFIRM,
                                      Cancelled=native.Cancelled, TERMINAL=dict(native.TERMINAL))

    def run_fixture(self, *words, timeout):
        if words[:1] == ("/usr/bin/env",):
            self.assertEqual(words[1], "PATH=" + self.engine.env["PATH"] + ":/usr/local/bin")
            words = words[2:]
        if words[1:3] == ("image", "tag") or words[1:3] == ("image", "inspect"):
            self.commands.append(words)
            return ""
        self.assertEqual(words[:6], ("/bin/zsh", "-f", "-c", 'source "$1" && shift && "$@"',
                                     "ai-vault", str(self.engine.src / "shell/ai-sandbox.zsh")))
        command = words[6:]
        self.commands.append(command)
        if command[0] == "vault-rm":
            self.rows.pop(command[1])
            shutil.rmtree(self.engine.lima / command[1])
        if command[0] in ("vault-stop", "vault-repair"):
            self.rows[command[1]]["status"] = "Stopped"
        if command[0] == "vault-init-base":
            self.machine("vault-base", "Stopped")
        return ""

    def machine(self, name, state, guest_os="Linux"):
        path = self.engine.lima / name
        path.mkdir()
        (path / "lima.yaml").write_text("arch: aarch64")
        (path / "disk").touch()
        self.rows[name] = {"name": name, "status": state, "config": {"os": guest_os}}

    def choose(self, action):
        args = approved_target("Stopped", "linux/" + action)
        result = request(self.engine, self.module, *args)
        self.assertTrue(self.closed)
        return result

    def test_read_only_inventory_omits_paths_macos_and_invalid_names(self):
        self.machine("alpha", "Running")
        self.machine("bravo", "Stopped")
        self.machine("mac-guest", "Stopped", "Darwin")
        self.rows["bad/name"] = {"name": "bad/name", "status": "Running", "config": {"os": "Linux"}}
        self.rows["mismatch"] = {"name": "different", "status": "Running", "config": {"os": "Linux"}}
        self.rows["alpha"].update(cpus=2,memory=2560*1024*1024)
        self.rows["alpha"]["config"]["mounts"] = [{"location": "/private/test-fixture"}]
        self.rows["bravo"].update(cpus=True, memory="private-memory", status="status with a path")
        calls = []
        no_native = SimpleNamespace(Actions=lambda *args: calls.append(args))
        result = request(self.engine,no_native,*approved_target("Stopped","linux/list"))
        self.assertEqual(result, {"opened": True, "inventory": (
            "alpha · Running · 2 CPU · 2560 MiB · 1 mounts\n"
            "bravo · Unknown · ? CPU · ? MiB · 0 mounts"
        )})
        self.assertEqual(calls, [])
        self.assertEqual(self.dialogs, [])
        self.assertEqual(self.commands, [])

    def test_empty_inventory_and_locked_scope(self):
        result = request(self.engine, None, *approved_target("New","linux/list"))
        self.assertEqual(result, {"opened": True, "inventory": "No Linux Vault VMs found."})
        with self.assertRaises(ValueError):
            approved_target("Locked","linux/list")

    def launch(self, target, open_run):
        args = approved_target("Stopped", "terminal/" + target)
        with patch.object(self.upstream, "Actions", self.module.Actions), \
             patch.object(self.upstream, "TERMINAL", self.module.TERMINAL), \
             patch.object(self.upstream.subprocess, "run", side_effect=open_run):
            return request(self.engine, self.upstream, *args)

    def test_refresh_and_rebind_require_local_selected_folder_consent(self):
        self.machine("vault-base", "Stopped")
        scripts = []

        def terminal_call(argv, **_):
            self.assertEqual(argv[0], self.upstream.OPEN)
            script = Path(argv[1]).read_text()
            scripts.append(script)
            return SimpleNamespace(returncode=0)

        for target, command, risk in (
            ("refresh-copy", "vault --refresh-copy", "archived and replaced"),
            ("rebind", "vault --rebind", "mounted read-write"),
        ):
            with self.subTest(target=target):
                self.dialogs.clear()
                self.assertEqual(self.launch(target, terminal_call), {"opened": True})
                self.assertTrue(self.closed)
                self.assertEqual([script for script, _ in self.dialogs],
                                 [self.upstream.ASK_FOLDER, self.upstream.CONFIRM, self.upstream.CONFIRM])
                self.assertIn(str(self.folder), self.dialogs[1][1])
                self.assertIn(risk, self.dialogs[1][1])
                lines = scripts[-1].splitlines()
                self.assertEqual(lines[0], "#!/bin/zsh -f")
                settings = next(line for line in lines if line.startswith("export AI_VAULT_SETTINGS="))
                self.assertEqual(shlex.split(settings), ["export", f"AI_VAULT_SETTINGS={self.engine.root}/ai-vault-settings.json"])
                self.assertIn(command, lines)
                self.assertNotIn("--apply", scripts[-1])

    def test_terminal_refuses_local_folder_that_contains_private_settings(self):
        self.machine("vault-base", "Stopped")
        for protected in (self.engine.root, self.engine.vol, self.engine.root.parent):
            self.folder = protected
            with self.subTest(folder=protected.name), self.assertRaises(ValueError):
                self.launch("refresh-copy", lambda *args, **kwargs: self.fail("Opened with protected folder"))

    def test_terminal_refuses_protected_second_vm_names_after_trimming(self):
        self.machine("vault-base", "Stopped")
        for name in ("  roam-123456789abcde  ", "vault-base"):
            self.enter = name
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.launch("second", lambda *args, **kwargs: self.fail("Opened a protected VM"))

    def test_cancelled_refresh_never_opens_terminal(self):
        self.machine("vault-base", "Stopped")
        self.cancel = True
        with self.assertRaises(ValueError):
            self.launch("refresh-copy", lambda *args, **kwargs: self.fail("Terminal opened after cancellation"))
        self.assertTrue(self.closed)

    def test_rebind_refuses_replaced_folder_and_unpinned_command(self):
        self.machine("vault-base", "Stopped")

        def replace_folder():
            self.folder.rename(self.folder.with_name("old-folder"))
            self.folder.mkdir()

        self.on_confirmation = replace_folder
        with self.assertRaises(ValueError):
            self.launch("rebind", lambda *args, **kwargs: self.fail("Terminal opened after folder replacement"))
        self.module.TERMINAL["rebind"] = ("vault --rebind --apply", True, "vault-base", None)
        with self.assertRaises(ValueError):
            self.launch("rebind", lambda *args, **kwargs: self.fail("Terminal opened with an unpinned command"))

    def test_terminal_selectors_take_no_arguments(self):
        for key in ("terminal/refresh-copy/other", "terminal/rebind .", "terminal/tmp-apply", "linux/list/alpha"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                approved_target("Stopped",key)

    def test_setup_is_fresh_only(self):
        self.assertEqual(self.choose("setup"), {"opened": True})
        self.assertEqual(self.commands, [("vault-init-base",)])
        self.assertIn("downloads", self.dialogs[0][1])
        with self.assertRaises(ValueError):
            self.choose("setup")
        self.assertEqual(self.commands, [("vault-init-base",)])

    def test_setup_will_not_remove_partial_vm(self):
        self.on_confirmation = lambda: self.machine("vault-base", "Stopped")
        with self.assertRaises(ValueError):
            self.choose("setup")
        self.assertEqual(self.commands, [])
        self.assertTrue(self.closed)

    def test_upgrade_uses_pinned_action_with_local_consent(self):
        self.machine("vault-base", "Stopped")
        self.cancel = True
        with self.assertRaises(self.upstream.Cancelled):
            self.choose("upgrade")
        self.assertEqual(self.commands, [])
        self.cancel = False
        self.assertEqual(self.choose("upgrade"), {"opened": True})
        self.assertEqual(self.commands, [("vault-upgrade",)])
        self.assertIn("download packages", self.dialogs[0][1])

    def test_upgrade_retags_local_image_only_with_same_container(self):
        self.machine("vault-base", "Stopped")
        path = self.engine.vol / "bin/container"
        self.container.return_value = (path, 1, 2, 3)
        self.assertEqual(self.choose("upgrade"), {"opened": True})
        self.assertEqual(self.commands, [
            ("vault-upgrade",),
            (path, "image", "tag", "ai-ephemeral", "127.0.0.1:1/pi-roam/ai-ephemeral:local"),
            (path, "image", "inspect", "127.0.0.1:1/pi-roam/ai-ephemeral:local"),
        ])
        self.assertIn("ai-ephemeral", self.dialogs[0][1])

    def test_stop_asks_for_name_and_confirms_the_exact_running_guest(self):
        self.machine(self.enter, "Running")
        self.machine("spare", "Running")
        self.assertEqual(self.choose("stop"), {"opened": True})
        self.assertEqual(self.commands, [("vault-stop", self.enter)])
        self.assertEqual(self.rows["spare"]["status"], "Running")
        self.assertEqual([script for script, _ in self.dialogs], [self.upstream.ASK_TEXT, self.upstream.CONFIRM])
        self.assertIn("Stop project-sample?", self.dialogs[1][1])

    def test_stop_refuses_state_drift(self):
        self.machine(self.enter, "Running")
        self.on_confirmation = lambda: self.rows[self.enter].update(status="Stopped")
        with self.assertRaises(ValueError):
            self.choose("stop")
        self.assertEqual(self.commands, [])

    def test_stop_all_enumerates_only_confirmed_linux_targets(self):
        self.machine("alpha", "Running")
        self.machine("bravo", "Running")
        self.machine("vault-base", "Stopped")
        self.assertEqual(self.choose("stop-all"), {"opened": True})
        self.assertEqual(self.commands, [("vault-stop", "alpha"), ("vault-stop", "bravo")])
        self.assertTrue(self.dialogs[0][1].endswith("\nalpha\nbravo"))
        self.assertNotIn("vault-base", self.dialogs[0][1])

    def test_stop_all_ignores_macos_and_rejects_changed_linux_inventory(self):
        self.machine("alpha", "Running")
        self.machine("mac-guest", "Running", "Darwin")
        self.assertEqual(self.choose("stop-all"), {"opened": True})
        self.assertEqual(self.commands, [("vault-stop", "alpha")])
        self.assertEqual(self.rows["mac-guest"]["status"], "Running")
        self.rows["alpha"]["status"] = "Running"
        self.commands.clear()
        self.on_confirmation = lambda: self.machine("bravo", "Running")
        with self.assertRaises(ValueError):
            self.choose("stop-all")
        self.assertEqual(self.commands, [])

    def test_repair_asks_for_exact_name_and_local_confirmation(self):
        self.machine(self.enter, "Broken")
        self.assertEqual(self.choose("repair"), {"opened": True})
        self.assertEqual(self.commands, [("vault-repair", self.enter)])
        self.assertEqual([script for script, _ in self.dialogs], [self.upstream.ASK_TEXT, self.upstream.CONFIRM])
        self.assertIn("Repair project-sample?", self.dialogs[1][1])

    def test_delete_asks_for_exact_name_and_local_confirmation(self):
        self.machine(self.enter, "Stopped")
        self.cancel = True
        with self.assertRaises(ValueError):
            self.choose("delete")
        self.assertEqual(self.commands, [])
        self.assertIn("Delete project-sample?", self.dialogs[1][1])
        self.cancel = False
        self.assertEqual(self.choose("delete"), {"opened": True})
        self.assertEqual(self.commands, [("vault-rm", self.enter)])
        self.assertNotIn(self.enter, self.rows)

    def test_protected_manifest_templates_and_macos_are_refused(self):
        for name in ("roam-test", "roam-opt", "roamopt-beta", "roamshare-team", "roamname-second", "vault-base", "vault-pilot", "vault-base-macos", "mac-guest"):
            self.enter = name
            self.machine(name, "Stopped", "Darwin" if name == "mac-guest" else "Linux")
            with self.assertRaises(ValueError):
                self.choose("delete")
        with self.assertRaises(ValueError):
            self.choose("repair")
        self.assertEqual(self.commands, [])
        self.assertEqual({script for script, _ in self.dialogs}, {self.upstream.ASK_TEXT})

    def test_repair_can_preserve_a_stopped_roam_disk(self):
        self.enter = self.engine.vm
        self.machine(self.enter, "Broken")
        self.assertEqual(self.choose("repair"), {"opened": True})
        self.assertEqual(self.commands, [("vault-repair", self.enter)])
        self.assertEqual(self.rows[self.enter]["status"], "Stopped")
        self.assertTrue((self.engine.lima / self.enter / "disk").exists())

    def test_replacement_between_dialog_and_command_is_refused(self):
        self.machine(self.enter, "Stopped")
        def replace_config():
            (self.engine.lima / self.enter / "lima.yaml").write_text("arch: aarch64\nnew: yes")
        self.on_confirmation = replace_config
        with self.assertRaises(ValueError):
            self.choose("delete")
        self.assertEqual(self.commands, [])
        self.assertTrue(self.closed)

    def test_selectors_cannot_include_names_or_run_when_locked(self):
        self.assertTrue(any(item["id"] == "linux/delete" for item in choices("Stopped")))
        with self.assertRaises(ValueError):
            approved_target("Locked", "linux/setup")
        for selector in ("linux/delete/project-sample", "linux/repair ../example", "linux/delete; pwd", "delete"):
            with self.assertRaises(ValueError):
                approved_target("Stopped", selector)
        self.enter = "--force"
        with self.assertRaises(ValueError):
            self.choose("delete")
        self.assertEqual(self.commands, [])


if __name__ == "__main__":
    unittest.main()
