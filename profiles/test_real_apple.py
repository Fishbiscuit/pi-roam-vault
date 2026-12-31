"""Run a real Apple Container throwaway against a disposable copy of the AI Vault parser."""

import argparse
from pathlib import Path
import json
import os
import shutil
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from profile_backend import Profiles, LOCAL_IMAGE, GIT_FINGERPRINT, digest, save, need
from tree import manifest, materialize, scan

CHECK = r"""
from pathlib import Path
import os
import platform
import subprocess
import sys

assert platform.system() == "Linux" and platform.machine() == "aarch64"
assert Path.cwd() == Path("/workspace")
assert not Path(".env").exists()
assert not os.environ.get("SSH_AUTH_SOCK")
test = [sys.executable, "-I", "-B", "tests/test_roam.py"]
before = subprocess.run(test, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
assert before.returncode == 1 and "FAILED (failures=2)" in before.stdout, before.stdout
print("ROAM_PROOF linux-arm64 parser_before=2/4 scoped_copy=true")
src = Path("bin/ai_vault_activity.py")
text = src.read_text()
for old, new in [
    ('("geminicli|gemini-cli", "Gemini CLI"), ("curl/", "curl")):',
     r'("geminicli|gemini-cli", "Gemini CLI"), (r"\bpi[- ]roam\b", "Pi Roam"), ("curl/", "curl")):'),
    ('"read": {"read", "grep", "glob", "list", "ls",',
     '"read": {"read", "grep", "glob", "find", "list", "ls",'),
]:
    assert text.count(old) == 1
    text = text.replace(old, new)
src.write_text(text)
run = subprocess.run(test, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
assert run.returncode == 0 and "Ran 4 tests" in run.stdout and "OK" in run.stdout, run.stdout
print("ROAM_PROOF linux-arm64 parser_after=4/4 no_ssh_forward=true")
"""


class Trial(Profiles):
    def __init__(self, config, args, task):
        super().__init__(config, local_terminal=True)
        self.args = args
        self.task = task
        self.proof = []

    def _environment(self, config=None):
        self.home = self.task / "private-home"
        self.volume = self.task / "state"
        self.upstream = self.args.upstream
        self.bundle = self.task / "unused-bundle"
        self.lima = self.volume / "lima"
        self.services = self.task / "absent-services.json"
        self.tools = [self.args.container.parent, Path("/usr/bin"), Path("/bin")]
        # Existing test-owned Apple services only. Production encrypted-volume setup
        # is outside this trial. No account or normal host home is supplied.
        self.env = {
            "PATH": str(self.args.container.parent) + ":/usr/bin:/bin:/usr/sbin",
            "HOME": str(self.home),
            "AI_VAULT_HOME": str(self.upstream),
            "AI_VAULT_VOL": str(self.volume),
            "AI_VAULT_LIMA": str(self.lima),
            "AI_VAULT_RSYNC": str(self.args.rsync),
            "AI_VAULT_SERVICES": str(self.services),
            "AI_VAULT_ACTIVITY": "on",
            "AI_TMP_CPUS": "1",
            "AI_TMP_MEMORY": "1g",
            "CONTAINER_APP_ROOT": str(self.args.container_state),
            "CONTAINER_INSTALL_ROOT": str(self.args.container.parent.parent),
        }
        return "disposable-real-apple-container-trial"

    def _command(self, args, **kwargs):
        code, output = super()._command(args, **kwargs)
        if Path(args[0]) == Path("/bin/zsh"):
            if code:
                # Private task log for a failing test on disposable inputs only.
                (self.task / ("failure-" + str(args[-1]) + ".log")).write_bytes(output)
            for line in output.decode("utf-8", "replace").splitlines():
                if line.startswith("ROAM_PROOF "):
                    self.proof.append(line[len("ROAM_PROOF "):])
                if line.startswith("Python 3."):
                    self.proof.append(line)
        return code, output


def main():
    cli = argparse.ArgumentParser()
    for name in ("upstream", "work", "project", "container", "container-state", "rsync"):
        cli.add_argument("--" + name, required=True, type=lambda path: Path(path).resolve())
    args = cli.parse_args()
    os.umask(0o077)
    args.work.mkdir(mode=0o700)
    task = args.work
    config = task / "config"
    for name in (config, task / "private-home", task / "state"):
        name.mkdir(mode=0o700)
    parser = task / "parser"
    source_before = manifest(scan(args.project))
    materialize(parser, scan(args.project))
    (parser / "trial.py").write_text(CHECK)
    (parser / ".env").write_text("ROAM_SYNTHETIC_UNUSED=1")
    live_source = task / "live-proof"
    live_source.mkdir(mode=0o700)
    (live_source / "proof.py").write_text('''from pathlib import Path
import platform
assert platform.system() == "Linux" and platform.machine() == "aarch64"
assert Path.cwd() == Path("/workspace")
Path("made-in-linux.txt").write_text("ephemeral Linux wrote this")
print("ROAM_PROOF linux-arm64 writable_project=true")
''')
    save(config / "profiles.json", {
        "gitFingerprint": digest((args.upstream / GIT_FINGERPRINT).read_bytes()),
        "profiles": {
            "parser": {"mode": "ephemeral-copy", "source": str(parser),
                       "argv": ["/usr/bin/python3", "-I", "-B", "trial.py"]},
            "mount": {"mode": "ephemeral-live", "source": str(live_source),
                      "argv": ["/usr/bin/python3", "-I", "-B", "proof.py"]},
            "empty": {"mode": "ephemeral-empty", "argv": ["/usr/bin/python3", "-V"]},
        },
    })
    host = Trial(config, args, task)
    host._environment()
    before, image = host._checked([args.container, "list", "--all", "--quiet"]), host._checked(
        [args.container, "image", "inspect", LOCAL_IMAGE])
    result = {}
    for name in ("empty", "parser", "mount"):
        request = host.plan(name, "run")
        result[name] = host.execute(name, "run", request["key"])
        need(result[name]["code"] == 0, f"{name} trial failed")
    need((live_source / "made-in-linux.txt").read_text() == "ephemeral Linux wrote this")
    receipt = result["parser"]["review"]
    changed = host.review_path("parser", receipt)
    need(changed.joinpath("bin/ai_vault_activity.py").read_bytes() != parser.joinpath("bin/ai_vault_activity.py").read_bytes())
    need(not (changed / ".env").exists())
    need(manifest(scan(args.project)) == source_before)
    after = host._checked([args.container, "list", "--all", "--quiet"])
    need(set(before.splitlines()) == set(after.splitlines()), "Check test container cleanup")
    activity = {}
    for log in (host.volume / "activity").glob("*.jsonl"):
        rows = [json.loads(line) for line in log.read_text().splitlines()]
        need(rows[0]["k"] == "start" and rows[0]["where"] == "tmp" and rows[0]["proxy"] is False)
        need(rows[-1]["k"] == "end" and rows[-1]["status"] == 0)
        activity[rows[0]["mode"]] = sum(record["k"] == "file" for record in rows)
    need(set(activity) == {"none", "copy", "live"}, "Missing upstream activity logs")
    report = {
        "runtime": "Apple Container",
        "image_reference": LOCAL_IMAGE,
        "image_inspect_fingerprint": digest(image.encode()),
        "guest_witness": host.proof,
        "copy_source_unchanged": True,
        "temporary_containers_released": True,
        "staged_intact": True,
        "upstream_activity": activity,
        "scope": "Actual Linux microVM; no credentials; tests ran from disposable files",
    }
    print(json.dumps(report, indent=2))
    (task / "proof.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
