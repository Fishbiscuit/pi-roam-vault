"""Create a separate copy of AI Vault's MIT activity logger and its original offline tests."""
from pathlib import Path
import shutil,sys
src,dst=map(Path,sys.argv[1:])
dst.mkdir(mode=0o700)
for n in ("LICENSE","README.md","bin/ai_vault_activity.py","tests/verify-activity.py"):
    (dst/n).parent.mkdir(parents=True,exist_ok=True)
    shutil.copyfile(src/n,dst/n)
(dst/"tests/test_roam.py").write_text('''"""Offline logger compatibility and regression tests."""
from pathlib import Path
import sys, unittest, tempfile
here=Path(__file__).resolve().parent
source=here/"verify-activity.py"
# Load upstream test definitions only. The suite's macOS dashboard driver needs macOS.
ns={"__file__":str(source)}
prefix=source.read_text().split("\\nmock = http.server.ThreadingHTTPServer",1)[0]
exec(compile(prefix,str(source),"exec"),ns)
log=ns["activity"]
class Logger(unittest.TestCase):
    def test_original_text_filters(self): ns["check_text"]()
    def test_original_file_comparison(self):
        with tempfile.TemporaryDirectory() as d:ns["check_files"](Path(d))
    def test_agent(self):
        for agent in ["pi-roam/1.10", "Pi Roam/1.10", "PI-ROAM/1.10"]:
            self.assertEqual(log.agent_name(agent),"Pi Roam")
        self.assertIsNone(log.agent_name("notpi-roaming"))
        self.assertEqual(log.agent_name("codex/5"),"Codex")
    def test_find(self):
        self.assertEqual(log.describe_tool("find",{"pattern":"*.py","path":"src"}),("read","*.py  in src"))
        self.assertEqual(log.describe_tool("edit",{"path":"a","newText":"example"}),("edit","a"))
if __name__=="__main__":unittest.main(verbosity=2)
''')
