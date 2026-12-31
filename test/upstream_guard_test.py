"""Exercise the pinned upstream boundary on disposable public copies."""
from pathlib import Path
import os, sys, tempfile, unittest
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"backend"))
from engine import Engine, guard_project, read, save, scan, transfer_source, valid, verify_release

class Guard(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name).resolve()
        self.vm="roam-aabbccddeeff00"
        self.slot=self.root/("transfer-"+self.vm)
        self.files={"pkg/approved.py":"print(1)\n"}
        for name in ["home/code","home/.ssh","volume/project","home/.config"]:
            (self.root/name).mkdir(parents=True,mode=0o700)
        self.cfg=dict(home=str(self.root/"home"),volume=str(self.root/"volume"),
                      path="/usr/bin:/bin:/usr/sbin:/sbin",services=str(self.root/"home/.config/services.json"),
                      bundle=str(self.root/"disk.sparsebundle"),upstream=os.environ["AI_VAULT_TEST_UPSTREAM"],
                      pins=read(ROOT/"upstream.json"),desktop=read(ROOT/"desktop.json"))

    def test_guard_real_project_and_transfer(self):
        guard_project(self.cfg,self.root/"home/code")
        for path in ["volume/project","home/.ssh","home"]:
            with self.assertRaises(ValueError):guard_project(self.cfg,self.root/path)
        with transfer_source(self.root,self.vm,self.files) as copy:
            guard_project(self.cfg,copy)
            self.assertEqual(scan(copy),self.files)
        self.assertFalse(self.slot.exists())

    def test_service_alias_and_wrong_release(self):
        rules=Path(self.cfg["services"])
        rules.symlink_to(self.root/"home/code/inside")
        with self.assertRaises(ValueError):guard_project(self.cfg,self.root/"home/code")
        for key in ("pins","desktop"):
            with self.assertRaises(ValueError):verify_release({**self.cfg,key:{}})
        for name in ("state.tfstate.backup","plAn.TFStaTe.1","file.pem","id_RSA.pub"):
            with self.assertRaises(ValueError):valid(name)

    def test_busy_or_interrupted_transfer(self):
        with self.assertRaises(RuntimeError):
            with transfer_source(self.root,self.vm,self.files) as copy:
                with self.assertRaises(FileExistsError):
                    with transfer_source(self.root,self.vm,None):self.fail()
                self.assertEqual(scan(copy),self.files)
                raise RuntimeError("cancelled")
        self.assertFalse(self.slot.exists())
        self.slot.symlink_to(self.root/"home/code")
        with self.assertRaises(FileExistsError):
            with transfer_source(self.root,self.vm,None):self.fail()
        self.assertTrue(self.slot.is_symlink())

    def test_no_old_rebind_or_pruning(self):
        v=object.__new__(Engine)
        v.root=self.root
        v.c=self.cfg
        v.vmstate=self.root/"volume"
        v.transfer=self.slot/"source"
        v.source=self.root/"home/code"
        (v.vmstate/".copy-source").write_text(str(v.vmstate/"project")+"\n")
        with self.assertRaises(ValueError):v.generation()
        v.check_transfer()
        for pref in [{"activity_keep_days":30},{"activity_log":False}]:
            save(self.root/"ai-vault-settings.json",pref)
            with self.assertRaises(ValueError):v.check_transfer()

if __name__=="__main__":unittest.main()
