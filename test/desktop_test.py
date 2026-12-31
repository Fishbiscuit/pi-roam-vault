"""Local owner dialog boundary tests. No UI, Keychain or VM calls."""
import unittest,sys
from pathlib import Path
from types import SimpleNamespace as Obj
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"backend"))
from desktop import choices,approved_target,request,TERMINAL,KEYS
class Desktop(unittest.TestCase):
    def test_pinned_actions(self):
        import os,json
        import desktop
        if not os.getenv("AI_VAULT_TEST_UPSTREAM"):
            self.skipTest("No local upstream checkout")
        src=Path(os.environ["AI_VAULT_TEST_UPSTREAM"]).resolve()
        root=Path(__file__).resolve().parents[1]
        pins={**json.loads((root/"upstream.json").read_text()),**json.loads((root/"desktop.json").read_text())}
        desktop.load(src,"ai_vault_activity",pins["bin/ai_vault_activity.py"])
        m=desktop.load(src,"ai_vault_actions",pins["bin/ai_vault_actions.py"])
        self.assertTrue(set(KEYS)<=set(m.KEYS))
        self.assertTrue(set(TERMINAL)<=set(m.TERMINAL))
        actions=m.Actions("/unused","/unused","/unused",lambda:[])
        self.assertTrue({"terminal","key-set","key-remove","unlock"}<=set(actions._actions))
        actions.close()
    def test_locked(self):
        self.assertEqual([i["id"] for i in choices("Locked")],["unlock"])
        self.assertEqual([i["id"] for i in choices("Broken")],["linux/list","keys/list","linux/repair-current"])
        self.assertRaises(ValueError,approved_target,"Locked","terminal/shell")
    def test_never_takes_input(self):
        for key in ("terminal/../../home","terminal/tmp-apply","unlock","key-set/github test",
                    "terminal/shell;ls","delete","key-set/custom","repair","terminal/rebind with-input",None):
            self.assertRaises(ValueError,approved_target,"Stopped",key)
    def test_local_confirmation_and_private_result(self):
        events=[]
        class Mock:
            _actions={"terminal":"terminal"}
            def __init__(self,*args):pass
            def _ask(self,*args):events.append("ask")
            def _run_job(self,a,t):events.append((a,t))
            def view(self):return {"state":"done","lines":["private"]}
            def close(self):events.append("close")
        m=Obj(Actions=Mock,CONFIRM="",KEYS=KEYS,TERMINAL=TERMINAL)
        v=Obj(vol="",lima="",image="")
        self.assertEqual(request(v,m,*approved_target("Stopped","terminal/tmp-shell")),{"opened":True})
        self.assertEqual(events,["ask",("terminal","tmp-shell"),"ask","close"])
        events.clear()
        def cancel(*args):raise ValueError()
        Mock._ask=cancel
        self.assertRaises(ValueError,request,v,m,*approved_target("Stopped","terminal/tmp-shell"))
        self.assertEqual(events,["close"])
if __name__=="__main__":unittest.main()
