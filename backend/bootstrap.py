"""Create the first Linux vault-base in a fresh, attached encrypted test vault."""

import argparse
from dataclasses import dataclass
import getpass
import hashlib
import json
from pathlib import Path
import os
import platform
import plistlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from engine import checkcfg

PLUGIN = HERE.parent
GIB = 1024**3
SYSTEM_PATH = "/usr/bin:/bin:/usr/sbin:/sbin"
SYSTEM_ENV = {"PATH": SYSTEM_PATH, "LANG": "C"}
BASE = "vault-base"
READY = "Golden base VM 'vault-base' is ready."
OVERRIDE = """user:
  name: pilot
  comment: Vault pilot
  home: /home/pilot
  uid: 1001
ssh:
  loadDotSSHPubKeys: false
  forwardAgent: false
  forwardX11: false
containerd:
  system: false
  user: false
networkOpts:
  hostLoopback: false
propagateProxyEnv: false
portForwards:
- guestIP: 0.0.0.0
  proto: any
  ignore: true
timezone: UTC
"""


def require(condition, message):
    if not condition:
        raise ValueError(message)


def canonical(path):
    require(path.is_absolute() and path.resolve() == path and str(path).isprintable(),
            "Use an absolute path without symlinks or control characters")
    return path


def file_identity(path, *, owned=False):
    details = canonical(path).lstat()
    require(stat.S_ISREG(details.st_mode) and details.st_nlink == 1 and not details.st_mode & 0o022,
            "Expected a regular file without shared write access")
    if owned:
        require(details.st_uid == os.getuid(), "Expected a file owned by this Mac account")
    return (details.st_dev, details.st_ino, details.st_uid, details.st_mode,
            details.st_size, details.st_mtime_ns, details.st_ctime_ns)


def directory_identity(path, *, owned=False):
    details = canonical(path).lstat()
    require(stat.S_ISDIR(details.st_mode), "Expected an ordinary directory")
    if owned:
        require(details.st_uid == os.getuid() and not details.st_mode & 0o022,
                "Expected a directory writable only by this Mac account")
    return details.st_dev, details.st_ino


@dataclass(frozen=True)
class Plan:
    upstream: Path
    lima: Path
    bundle: Path
    volume: Path
    cpus: int = 2
    memory: int = 4
    disk: int = 16

    @property
    def lima_home(self):
        return self.volume / "lima"

    @property
    def state(self):
        return self.volume / ".roam-bootstrap"

    @property
    def override(self):
        return self.lima_home / "_config/override.yaml"

    @property
    def phrase(self):
        return f"CREATE {BASE} ON {self.volume.name}"


def command_output(argv, env=SYSTEM_ENV, timeout=10):
    return subprocess.check_output(argv, env=env, timeout=timeout, stderr=subprocess.DEVNULL)


def platform_check():
    require(platform.system() == "Darwin" and platform.machine() == "arm64",
            "Run this setup on an Apple Silicon Mac")
    macos = command_output(["/usr/bin/sw_vers", "-productVersion"]).decode().strip()
    require(int(macos.split(".")[0]) >= 26, "Use macOS 26 or newer")
    try:
        command_output(["/usr/sbin/pkgutil", "--pkg-info", "com.apple.pkg.RosettaUpdateAuto"])
    except subprocess.CalledProcessError as error:
        raise ValueError("Install Apple's Rosetta before running the upstream Linux template setup") from error


def check_lima(executable):
    # Lima resolves a home even for --version. The readiness command gets its own.
    with tempfile.TemporaryDirectory(prefix="roam-base-check-") as home:
        user = getpass.getuser()
        env = {**SYSTEM_ENV, "HOME": home, "USER": user, "LOGNAME": user, "XDG_CACHE_HOME": home,
               "XDG_CONFIG_HOME": home, "XDG_DATA_HOME": home, "LIMA_HOME": home}
        try:
            value = command_output([executable, "--version"], env)
        except subprocess.CalledProcessError as error:
            raise ValueError(f"The selected Lima executable failed its version check (exit {error.returncode})") from error
    match = re.search(rb"\bversion (\d+)\.(\d+)\.(\d+)", value)
    require(match and tuple(map(int, match.groups())) >= (2, 3, 0), "Use Lima 2.3 or newer")


def mount_identity(plan):
    require(plan.volume.is_mount(), "Unlock the dedicated encrypted vault locally before creating a template")
    images = plistlib.loads(command_output(["/usr/bin/hdiutil", "info", "-plist"]))["images"]
    matches = [image for image in images
               if any(entity.get("mount-point") == str(plan.volume) for entity in image["system-entities"])]
    require(len(matches) == 1 and matches[0].get("image-path") == str(plan.bundle)
            and matches[0].get("image-encrypted") is True,
            "Mounted volume does not match the requested encrypted sparsebundle")
    return directory_identity(plan.volume), directory_identity(plan.bundle, owned=True)


def checked_pins(upstream):
    expected = json.loads((PLUGIN / "upstream.json").read_text())
    receipt = {}
    for relative, digest in expected.items():
        path = upstream / relative
        before = file_identity(path)
        data = path.read_bytes()
        require(hashlib.sha256(data).hexdigest() == digest and before == file_identity(path),
                f"Pinned AI Vault source changed at {relative}")
        receipt[relative] = before
    require(os.access(upstream / "bin/ai-sandbox", os.X_OK), "The pinned upstream helper must be executable")
    return receipt


def fresh_lima(plan):
    require(not os.path.lexists(plan.state), "This vault already has a template setup record")
    if not os.path.lexists(plan.lima_home):
        return None
    home = directory_identity(plan.lima_home, owned=True)
    names = {entry.name for entry in plan.lima_home.iterdir()}
    require(names <= {"_config"}, "Use an empty dedicated Lima home for first-time setup")
    if not names:
        return (home,)
    config = directory_identity(plan.override.parent, owned=True)
    files = {entry.name for entry in plan.override.parent.iterdir()}
    require(files <= {"override.yaml"}, "The dedicated Lima configuration has unexpected files")
    if not files:
        return home, config
    override = file_identity(plan.override, owned=True)
    require(plan.override.read_bytes() == OVERRIDE.encode() and override == file_identity(plan.override, owned=True),
            "The existing Lima override differs from the bounded Linux setup policy")
    return home, config, override


def preflight(plan):
    for path in (plan.volume, plan.bundle, plan.upstream, plan.lima):
        canonical(path)
    require(plan.volume.parent == Path("/Volumes") and re.fullmatch(r"[A-Za-z0-9_-]+", plan.volume.name),
            "Choose the dedicated mounted vault under /Volumes")
    require(plan.bundle.suffix == ".sparsebundle", "Choose a dedicated encrypted sparsebundle")
    require(plan.lima.name == "limactl" and ":" not in str(plan.lima.parent)
            and os.access(plan.lima, os.X_OK), "Choose an installed limactl executable")
    require(1 <= plan.cpus <= 4 and 2 <= plan.memory <= 6 and 6 <= plan.disk <= 24,
            "Use 1–4 CPUs, 2–6 GiB RAM and a 6–24 GiB virtual disk")
    platform_check()
    vm_tool = file_identity(plan.lima)
    check_lima(plan.lima)
    mounts = mount_identity(plan)
    require(shutil.disk_usage(plan.volume).free >= 4 * GIB,
            "Allow at least 4 GiB in the dedicated vault for Ubuntu and provisioning")
    require(shutil.disk_usage(plan.bundle.parent).free >= 10 * GIB,
            "Allow at least 10 GiB free on the host for setup, swap and workspace growth")
    return vm_tool, mounts, checked_pins(plan.upstream), fresh_lima(plan)


def environment(plan):
    home = plan.state / "home"
    cache = plan.state / "cache"
    temp = plan.state / "tmp"
    return {
        "PATH": ":".join((str(plan.lima.parent), str(Path(sys.executable).parent), SYSTEM_PATH)),
        "HOME": str(home), "USER": getpass.getuser(), "LOGNAME": getpass.getuser(),
        "TMPDIR": str(temp) + "/", "XDG_CACHE_HOME": str(cache),
        "XDG_CONFIG_HOME": str(home / ".config"), "XDG_DATA_HOME": str(home / ".local/share"),
        "LANG": "en_US.UTF-8", "LIMA_HOME": str(plan.lima_home),
        "AI_VAULT_LIMA": str(plan.lima_home), "AI_VAULT_VOL": str(plan.volume),
        "AI_VAULT_BUNDLE": str(plan.bundle), "AI_VAULT_BASE_CPUS": str(plan.cpus),
        "AI_VAULT_BASE_MEMORY": str(plan.memory), "AI_VAULT_BASE_DISK": str(plan.disk),
    }


def verify_base(plan, env):
    instance = plan.lima_home / BASE
    directory_identity(instance, owned=True)
    file_identity(instance / "lima.yaml", owned=True)
    file_identity(instance / "disk", owned=True)
    require(not any(instance.glob(".copy-*")), "Unexpected inherited copy data in the Linux template")
    data = json.loads(command_output([plan.lima, "list", "--json", BASE], env=env))
    try:
        checkcfg(data, BASE)
    except (KeyError, ValueError, TypeError) as error:
        raise ValueError("Linux template failed the expected Lima isolation configuration checks") from error
    require(data["status"] == "Stopped" and data["cpus"] == plan.cpus
            and data["memory"] == plan.memory * GIB and data["disk"] == plan.disk * GIB,
            "Linux template is not stopped with the approved resources")
    user = data["config"].get("user", {})
    require(user.get("name") == "pilot" and user.get("uid") == 1001,
            "Linux template does not use the dedicated pilot guest account")
    require(plan.override.read_bytes() == OVERRIDE.encode(), "The setup override changed")
    return data


def run_upstream(plan, env):
    command = ["/bin/zsh", "-f", "-c", 'source "$1" && vault-init-base --os linux',
               "ai-vault", str(plan.upstream / "shell/ai-sandbox.zsh")]
    log_path = plan.state / "setup.log"
    with log_path.open("xb") as log:
        os.fchmod(log.fileno(), 0o600)
        try:
            process = subprocess.run(command, env=env, cwd=plan.upstream, timeout=2700, check=False,
                                     stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
        except subprocess.SubprocessError as error:
            raise ValueError(f"Upstream setup could not finish. Read the private log at {log_path}") from error
    with log_path.open("rb") as log:
        log.seek(max(0, log_path.stat().st_size - 65536))
        tail = log.read()
    require(process.returncode == 0 and READY.encode() in tail.splitlines(),
            f"Upstream setup did not report a newly provisioned Linux template (exit {process.returncode}). Read {log_path}")


def create(plan, confirm=input, execute=run_upstream):
    before = preflight(plan)
    print(f"Create {BASE} on {plan.volume}")
    print(f"{plan.cpus} CPUs · {plan.memory} GiB RAM · {plan.disk} GiB virtual disk")
    print("AI Vault downloads the stock Ubuntu image and provisions its Linux packages and OpenCode.")
    if confirm(f"Type {plan.phrase} to continue: ") != plan.phrase:
        print("Template setup canceled.")
        return False
    require(preflight(plan) == before, "Setup inputs changed during confirmation")
    plan.state.mkdir(mode=0o700)
    record = plan.state / "status"
    record.write_text("incomplete\n")
    env = environment(plan)
    try:
        for name in ("HOME", "XDG_CACHE_HOME", "TMPDIR"):
            Path(env[name]).mkdir(mode=0o700)
        plan.override.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if not os.path.lexists(plan.override):
            with plan.override.open("xb") as out:
                out.write(OVERRIDE.encode())
        require(file_identity(plan.override, owned=True) and plan.override.read_bytes() == OVERRIDE.encode()
                and not os.path.lexists(plan.lima_home / BASE), "Fresh Lima setup changed unexpectedly")
        execute(plan, env)
        require(mount_identity(plan) == before[1] and checked_pins(plan.upstream) == before[2],
                "Setup mount or upstream files changed before verification")
        verify_base(plan, env)
        record.write_text("ready\n")
    except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError) as error:
        raise ValueError(f"Template setup is incomplete. Inspect this dedicated vault in AI Vault. {error}") from error
    print("The stopped Linux template is ready. Continue with project enrollment in the setup wizard.")
    return True


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("upstream", "lima", "bundle", "volume"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--cpus", type=int, default=2)
    parser.add_argument("--memory", type=int, default=4, help="Guest memory in GiB")
    parser.add_argument("--disk", type=int, default=16, help="Guest disk in GiB")
    parser.add_argument("--check", action="store_true", help="Check readiness without creating a template")
    args = parser.parse_args(argv)
    plan = Plan(args.upstream, args.lima, args.bundle, args.volume, args.cpus, args.memory, args.disk)
    if args.check:
        preflight(plan)
        print(f"The dedicated vault is ready for {BASE} setup. The planned virtual disk is {plan.disk} GiB.")
        return 0
    require(sys.stdin.isatty() and sys.stdout.isatty(), "Run template setup in a local interactive terminal")
    return 0 if create(plan) else 1


if __name__ == "__main__":
    try:
        os.umask(0o077)
        sys.exit(main())
    except (ValueError, OSError, KeyError, TypeError, EOFError, subprocess.SubprocessError) as error:
        sys.exit(f"Setup stopped. {error}")
