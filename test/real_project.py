"""Copy the pinned public MIT activity logger and its offline test fixture."""

from hashlib import sha256
import json
from pathlib import Path
import sys


UPSTREAM_FILES = ("LICENSE", "README.md", "bin/ai_vault_activity.py", "tests/verify-activity.py")
LOCAL_TEST = '''"""Offline logger compatibility and regression tests."""
from pathlib import Path
import sys, unittest, tempfile
here=Path(__file__).resolve().parent
source=here/"verify-activity.py"
# Load upstream test definitions only. The suite's macOS dashboard driver needs macOS.
ns={"__file__":str(source)}
prefix, marker, _ = source.read_text().partition("\\nmock = http.server.ThreadingHTTPServer(")
if not marker:
    raise RuntimeError("Pinned upstream test driver changed")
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
'''


def main():
    source, destination = map(Path, sys.argv[1:])
    expected = json.loads(Path(__file__).with_name("sample-source.json").read_text())
    files = {name: (source / name).read_bytes() for name in UPSTREAM_FILES}
    files["tests/test_roam.py"] = LOCAL_TEST.encode()
    if {name: sha256(data).hexdigest() for name, data in files.items()} != expected:
        sys.exit("The activity parser sample does not match the pinned public fixture.")
    destination.mkdir(mode=0o700)
    for name, data in files.items():
        path = destination / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)


if __name__ == "__main__":
    main()
