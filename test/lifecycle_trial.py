"""Run pinned upstream Linux lifecycle functions on a synthetic local inventory.

AI_VAULT_TEST_UPSTREAM must point to the local, pinned AI Vault checkout. The
real Actions, Zsh functions and setup/upgrade Bash code run against temporary
Lima and Container executables. Native dialogs are represented by test inputs.
"""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

PLUGIN = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PLUGIN / "backend"))
from desktop import approved_target, load, request
from engine import digest, read, safe


FAKE_EXECUTABLE = r'''
import json
import os
from pathlib import Path
import shutil
import sys

binary = Path(sys.argv[0]).resolve()
root = binary.parent.parent
assert root.name.startswith("roam-lifecycle-")
assert (root / ".lifecycle-trial").read_text() == "temporary synthetic inventory"
assert Path(os.environ["AI_VAULT_VOL"]) == root / "vault"
if binary.name == "limactl":
    assert Path(os.environ["LIMA_HOME"]) == root / "vault/lima"
args = sys.argv[1:]
inventory = root / "inventory.json"
rows = json.loads(inventory.read_text())
lima = root / "vault/lima"
events = root / "events.jsonl"

if binary.name == "container":
    if args[:1] == ["build"]:
        assert args[1:6] == ["--dns-option", "no-aaaa", "--no-cache", "-t", "ai-ephemeral"]
        assert len(args) == 7 and Path(args[-1]).name == "docker"
    elif args == ["builder", "stop"]:
        pass
    elif args == ["image", "tag", "ai-ephemeral", "127.0.0.1:1/pi-roam/ai-ephemeral:local"]:
        (root / "tagged").touch()
    elif args == ["image", "inspect", "127.0.0.1:1/pi-roam/ai-ephemeral:local"]:
        assert (root / "tagged").is_file()
        print('[{"digest":"synthetic"}]')
    else:
        sys.exit("Unexpected synthetic Container operation")
    with events.open("a", encoding="utf-8") as log:
        log.write(json.dumps(["container", *args]) + "\n")
    sys.exit(0)

assert binary.name == "limactl"
if args == ["--version"]:
    print("limactl version 2.3.2")
    sys.exit(0)
if args == ["list", "-q"]:
    print("\n".join(sorted(rows)))
    sys.exit(0)
if args[:3] == ["list", "-f", "{{.Status}}"] and len(args) == 4:
    print(rows[args[3]]["status"])
    sys.exit(0)

if args == ["start", "vault-base"]:
    assert rows["vault-base"]["status"] == "Stopped"
    rows["vault-base"]["status"] = "Running"
elif args[:3] == ["start", "--yes", "--name=vault-base"]:
    assert "vault-base" not in rows
    assert "--mount-none" in args and args[-1] == "template:default"
    assert '.networkOpts.hostLoopback=false' in args[args.index("--set") + 1]
    instance = lima / "vault-base"
    instance.mkdir()
    (instance / "lima.yaml").write_text("arch: aarch64")
    (instance / "disk").write_text("synthetic template disk")
    rows["vault-base"] = {"name":"vault-base", "status":"Running", "config":{"os":"Linux","mounts":[]}}
elif args[:4] == ["shell", "vault-base", "bash", "-lc"] and len(args) == 5:
    assert rows["vault-base"]["status"] == "Running"
    # The pinned guest provisioning string is checked and never executed.
    assert "npm install -g @opencode/cli" in args[4]
    print("synthetic guest package command")
    args = ["shell", "vault-base", "provision-or-upgrade"]
elif args[:1] == ["stop"] and len(args) in (2, 3):
    name = args[-1]
    assert rows[name]["config"]["os"] == "Linux"
    if len(args) == 3:
        assert args[1] == "--force" and rows[name]["status"] == "Broken"
    rows[name]["status"] = "Stopped"
elif args == ["delete", "retire-sample"]:
    assert rows["retire-sample"]["status"] == "Stopped"
    del rows["retire-sample"]
    shutil.rmtree(lima / "retire-sample")
else:
    sys.exit("Unexpected synthetic Lima operation")

inventory.write_text(json.dumps(rows))
with events.open("a", encoding="utf-8") as log:
    log.write(json.dumps(["limactl", *args]) + "\n")
'''


class LifecycleTrial(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        configured = os.environ.get("AI_VAULT_TEST_UPSTREAM")
        if not configured:
            raise unittest.SkipTest("Set AI_VAULT_TEST_UPSTREAM to the pinned local AI Vault checkout")
        cls.upstream = Path(configured).resolve(strict=True)
        pins = {**read(PLUGIN / "upstream.json"), **read(PLUGIN / "desktop.json")}
        for file in ("shell/ai-sandbox.zsh", "bin/ai-sandbox", "bin/ai_vault_activity.py", "bin/ai_vault_actions.py"):
            if digest(safe(cls.upstream / file).read_bytes()) != pins[file]:
                raise ValueError(f"Pinned lifecycle input changed at {file}")
        with patch.dict(sys.modules):
            load(cls.upstream, "ai_vault_activity", pins["bin/ai_vault_activity.py"])
            cls.native = load(cls.upstream, "ai_vault_actions", pins["bin/ai_vault_actions.py"])

    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="roam-lifecycle-")
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        self.volume = self.root / "vault"
        self.lima = self.volume / "lima"
        self.lima.mkdir(parents=True)
        self.inventory_file = self.root / "inventory.json"
        self.inventory_file.write_text("{}")
        self.events_file = self.root / "events.jsonl"
        self.events_file.touch()
        (self.root / ".lifecycle-trial").write_text("temporary synthetic inventory")
        tools = self.root / "tools"
        tools.mkdir()
        for name in ("limactl", "container"):
            exe = tools / name
            exe.write_text(f"#!{sys.executable}\n{FAKE_EXECUTABLE}")
            exe.chmod(0o700)
        self.env = {
            "PATH": str(tools) + ":/usr/bin:/bin:/usr/sbin:/sbin", "HOME": str(self.root),
            "AI_VAULT_VOL": str(self.volume), "AI_VAULT_BUNDLE": str(self.root / "unused-bundle"),
            "AI_VAULT_LIMA": str(self.lima), "LIMA_HOME": str(self.lima),
        }
        self.engine = SimpleNamespace(src=self.upstream, vol=self.volume, lima=self.lima,
                                      image=self.root / "unused-bundle", vm="roam-sample",
                                      env=self.env, machines=self.inventory, run=self.execute)
        self.dialogs = []
        self.mutations = []
        self.target = ""
        self.on_confirm = lambda: None
        self.cancel = False
        native = self.native
        case = self

        class TestActions(native.Actions):
            def _ask(self, script, *texts):
                case.dialogs.append((script, texts[0]))
                if script == native.ASK_TEXT:
                    return case.target
                if script == native.CONFIRM:
                    if case.cancel:
                        raise native.Cancelled()
                    case.on_confirm()
                    return ""
                raise AssertionError("Unexpected native dialog")

            def _run(self, *_args, **_kwargs):
                raise AssertionError("Native host actions must use the isolated test command path")

        self.module = SimpleNamespace(Actions=TestActions, ASK_TEXT=native.ASK_TEXT, CONFIRM=native.CONFIRM)

    def execute(self, *argv, timeout):
        self.mutations.append(argv)
        if argv[0] not in ("/bin/zsh", "/usr/bin/env", self.root / "tools/container"):
            raise AssertionError("Unexpected host executable")
        proc = subprocess.run(argv, cwd=self.root, env=self.env, check=False, timeout=min(10, timeout),
                              capture_output=True, text=True)
        if proc.returncode:
            self.fail(f"Synthetic lifecycle command failed. {proc.stderr.strip()}")
        return proc.stdout

    def inventory(self):
        return json.loads(self.inventory_file.read_text())

    def create_fixture(self, name, status, guest_os="Linux"):
        instance = self.lima / name
        instance.mkdir()
        (instance / "lima.yaml").write_text("arch: aarch64")
        (instance / "disk").write_text("synthetic guest disk")
        rows = self.inventory()
        rows[name] = {"name": name, "status": status, "config": {"os": guest_os}}
        self.inventory_file.write_text(json.dumps(rows))

    def event_list(self):
        return [json.loads(line) for line in self.events_file.read_text().splitlines()]

    def choose(self, action, name=""):
        self.target = name
        return request(self.engine, self.module, *approved_target("New", "linux/" + action))

    def test_setup_upgrade_list_stop_repair_and_delete(self):
        self.assertEqual(self.choose("list"), {"opened": True, "inventory": "No Linux Vault VMs found."})
        self.assertEqual(self.choose("setup"), {"opened": True})
        self.assertEqual(self.inventory()["vault-base"]["status"], "Stopped")
        first_disk = (self.lima / "vault-base/disk").stat().st_ino
        self.assertEqual(self.choose("upgrade"), {"opened": True})
        self.assertEqual((self.lima / "vault-base/disk").stat().st_ino, first_disk)
        self.assertTrue((self.root / "tagged").exists())
        self.create_fixture("active", "Running")
        self.create_fixture("separate", "Running")
        self.create_fixture("mac-guest", "Running", guest_os="Darwin")
        self.create_fixture("roam-sample", "Broken")
        self.create_fixture("retire-sample", "Stopped")
        self.assertEqual(self.choose("stop", "active"), {"opened": True})
        self.assertEqual(self.inventory()["separate"]["status"], "Running")
        self.assertEqual(self.choose("repair", "roam-sample"), {"opened": True})
        self.assertTrue((self.lima / "roam-sample/disk").is_file())
        self.assertEqual(self.choose("stop-all"), {"opened": True})
        self.assertEqual(self.inventory()["mac-guest"]["status"], "Running")
        self.assertEqual(self.choose("delete", "retire-sample"), {"opened": True})
        self.assertFalse((self.lima / "retire-sample").exists())
        events = self.event_list()
        self.assertEqual(events[-5:], [
            ["limactl", "stop", "active"], ["limactl", "stop", "--force", "roam-sample"],
            ["limactl", "stop", "separate"], ["limactl", "stop", "retire-sample"],
            ["limactl", "delete", "retire-sample"],
        ])
        self.assertEqual([event for event in events if event[:2] == ["limactl", "shell"]], [
            ["limactl", "shell", "vault-base", "provision-or-upgrade"],
            ["limactl", "shell", "vault-base", "provision-or-upgrade"],
        ])
        self.assertEqual([event[:3] for event in events if event[0] == "container"], [
            ["container", "build", "--dns-option"], ["container", "builder", "stop"],
            ["container", "image", "tag"], ["container", "image", "inspect"],
        ])

    def test_cancelled_and_changed_target_never_reach_shell(self):
        self.create_fixture("active", "Running")
        self.cancel = True
        with self.assertRaises(self.native.Cancelled):
            self.choose("stop", "active")
        self.cancel = False
        self.on_confirm = lambda: (self.lima / "active/lima.yaml").write_text("changed")
        with self.assertRaises(ValueError):
            self.choose("stop", "active")
        self.assertEqual(self.mutations, [])
        self.assertEqual(self.inventory()["active"]["status"], "Running")


if __name__ == "__main__":
    unittest.main(verbosity=2)
