"""The actual broker and pinned repair function run against a temporary Lima inventory."""
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import lifecycle_trial as fixture
import broker
import management
from engine import Engine, checkcfg, digest, read, save


class NativeManagement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture.LifecycleTrial.setUpClass()

    def setUp(self):
        f = self.f = fixture.LifecycleTrial("test_setup_upgrade_list_stop_repair_and_delete")
        f.setUp()
        self.addCleanup(f.doCleanups)
        v = self.v = object.__new__(Engine)
        v.root, v.vol, v.lima, v.src = f.root, f.volume, f.lima, f.upstream
        v.base, v.alias = "vault-base", "alpha"
        v.env, v.run, v.machines = f.env, f.execute, f.inventory
        v.mounted = lambda: True
        v.agent = v.command = "off"
        v.service, v.providers, v.relay, v.argv = "", False, False, ["test"]
        v.c = {"desktop":read(HERE.parent/"desktop.json"),"pins":read(HERE.parent/"upstream.json"),
               "projects":{"alpha":{"source":"sample"}}}
        save(f.root/"vault.json", v.c)
        v.vm = "roam-" + digest(b"alpha\nsample")[:14]
        v.vmstate = v.lima/v.vm
        v.store = v.vol/"roam"/v.vm
        v.store.parent.mkdir(mode=0o700)
        v.store.mkdir(mode=0o700)
        v.record = v.store/"manifest.json"
        f.create_fixture(v.vm, "Broken")
        v.vmstate.chmod(0o700)
        rows = v.machines()
        rows[v.vm].update(cpus=1,memory=2**30,disk=4*2**30,config={
          "os":"Linux","arch":"aarch64","vmType":"vz","mounts":[],"networkOpts":{"hostLoopback":False},
          "propagateProxyEnv":False,"containerd":{},"ssh":{},
          "portForwards":[{"ignore":True,"proto":"any","guestPortRange":[1,65535]}]})
        save(f.inventory_file,rows)
        save(v.record,{"vm":v.vm,"disk":(v.vmstate/"disk").stat().st_ino,
             "config":digest((v.vmstate/"lima.yaml").read_bytes()),"generation":"original"})
        (v.vmstate/"boot-session.tmp").write_text("boot-A")

    def status(self,value):
        rows = self.v.machines()
        rows[self.v.vm]["status"] = value
        save(self.f.inventory_file,rows)

    def review(self, action=management.REPAIR):
        return broker.dispatch(self.v,{"op":"managementPlan","action":action})["key"]

    def approve(self,key,action=management.REPAIR):
        return broker.dispatch(self.v,{"op":"managementRun","action":action,"key":key})

    def test_broken_inspection_and_checked_repair(self):
        v = self.v
        with self.assertRaises(ValueError):
            checkcfg(v.machines()[v.vm],v.vm)
        with self.assertRaises(ValueError):
            v.status()
        info=broker.dispatch(v,{"op":"info"})
        self.assertEqual(info["state"],"Broken")
        self.assertEqual({a["id"] for a in info["desktopActions"]},{"linux/list","keys/list",management.REPAIR})
        disk=(v.vmstate/"disk").stat().st_ino
        key=self.review()
        self.assertFalse(self.f.event_list())
        result=self.approve(key)
        self.assertIn("stopped",result["summary"])
        self.assertEqual(self.f.event_list(),[["limactl","stop","--force",v.vm]])
        self.assertEqual((v.vmstate/"disk").stat().st_ino,disk)
        self.assertEqual(v.status()["state"],"Stopped")
        with self.assertRaises(ValueError):self.approve(key)

    def test_no_wrong_target_or_healthy_repair(self):
        for operation in ["linux/repair-current other","linux/repair","other",management.STOP]:
            with self.assertRaises(ValueError):self.review(operation)
        for state in ("Stopped","Running"):
            self.status(state)
            with self.assertRaises(ValueError):self.review()
        self.assertFalse(self.f.mutations)

    def test_refuse_swapped_disk_yaml_manifest_or_restart(self):
        v=self.v
        for file in [v.vmstate/"disk",v.vmstate/"lima.yaml",v.record,v.vmstate/"boot-session.tmp"]:
            with self.subTest(file=file.name):
                key=self.review()
                previous=file.with_suffix(".backup")
                file.rename(previous)
                if file==v.record:save(file,{**read(previous),"generation":"different"})
                else:file.write_text("changed")
                with self.assertRaises(ValueError):self.approve(key)
                previous.replace(file)
        self.assertFalse(self.f.mutations)

    def test_repair_refuses_unpinned_upstream_shell(self):
        with patch.dict(self.v.c["pins"], {"shell/ai-sandbox.zsh": "0" * 64}):
            key = self.review()
            with self.assertRaises(ValueError):
                self.approve(key)
        self.assertFalse(self.f.event_list())
        self.assertEqual(self.v.status(inspect_broken=True)["state"], "Broken")

    def test_not_stopped_not_success(self):
        with patch.object(management,"run_linux_shell"):
            with self.assertRaises(ValueError):self.approve(self.review())

    def test_batch_stop_excludes_unenrolled_and_refuses_drift(self):
        self.f.create_fixture("unrelated","Running")
        self.status("Running")
        key=self.review(management.STOP)
        (self.v.vmstate/"boot-session.tmp").write_text("boot-B")
        with self.assertRaises(ValueError):self.approve(key,management.STOP)
        self.assertFalse(self.f.mutations)
        self.approve(self.review(management.STOP),management.STOP)
        self.assertEqual(self.f.event_list(),[["limactl","stop",self.v.vm]])
        self.assertEqual(self.f.inventory()["unrelated"]["status"],"Running")

    def test_key_action_requires_postcondition_even_if_upstream_reports_success(self):
        import desktop, os
        self.status("Stopped")
        v=self.v
        with patch.dict(os.environ), patch.object(desktop,"load"), patch.object(desktop,"request",side_effect=lambda *args: {"opened":True}), patch("key_status.present") as present:
            for target, expected in [("key-remove/github",False),("key-set/openai",True)]:
                for outcome in (True,False,None):
                    present.return_value=outcome
                    result=desktop.invoke(v,target)
                    self.assertEqual("unconfirmed" in result["summary"],outcome is not expected)
                    self.assertEqual(set(result),{"opened","summary"})

    def test_expired_terminal_can_be_discarded_without_guest_shell(self):
        self.v.command="offline"
        with patch("interactive.finish",return_value={}) as finish:
            result=broker.dispatch(self.v,{"op":"terminalDiscard","boot":"original","id":"b"*32})
            self.assertTrue(result["discarded"])
            finish.assert_called_once_with(self.v,"original","b"*32,True)
        self.assertFalse(self.f.mutations)

if __name__=="__main__":unittest.main()
