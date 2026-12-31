"""Optional AI Vault profiles using only trusted local enrollment and pinned upstream commands."""

from contextlib import ExitStack, contextmanager
from pathlib import Path
from typing import Literal, NamedTuple, Optional, TypedDict
import json
import os
import plistlib
import re
import secrets
import selectors
import shlex
import shutil
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "backend"))
from engine import private, read, safe, save, check_argv
from tree import digest, folder, manifest, materialize, need, scan
from credential_sources import MANAGERS, FINGERPRINT, resolve_command
import throwaway_reviews

Mode = Literal["live", "linux-copy", "macos", "ephemeral-empty", "ephemeral-copy", "ephemeral-live"]
Action = Literal["run", "stop", "pull", "repair"]
MODES = ("live", "linux-copy", "macos", "ephemeral-empty", "ephemeral-copy", "ephemeral-live")
LIVE_MODES = ("live", "ephemeral-live")
COPY_MODES = ("linux-copy", "macos")
AI_PROVIDERS = ("anthropic", "gemini", "ollama", "openai", "openrouter")
GITHUB_REPO = r"[A-Za-z0-9-]+/(?!\.{1,2}$)[A-Za-z0-9._-]+"
TITLES = {
    "live": "Linux Vault with writable host folder",
    "linux-copy": "Linux Vault (copy mode)",
    "macos": "Experimental macOS Vault (copy mode)",
    "ephemeral-empty": "Throwaway Linux microVM (no project files)",
    "ephemeral-copy": "Throwaway Linux microVM (project copy)",
    "ephemeral-live": "Throwaway Linux microVM (writable host folder)",
}
ALIAS = r"[a-z][a-z0-9-]{0,30}"
VM_LABEL = r"[a-z][a-z0-9-]{0,12}"
REVIEW = r"[a-f0-9]{24}"
GIT_FINGERPRINT = "bin/ai-vault-git-fingerprint.py"
LOCAL_IMAGE = "127.0.0.1:1/pi-roam/ai-ephemeral:local"


class Plan(TypedDict):
    title: str
    body: str
    key: str


class Outcome(TypedDict, total=False):
    status: str
    code: int
    text: str
    review: str


class Profile(NamedTuple):
    alias: str
    mode: Mode
    source: Optional[Path]
    argv: list[str]
    ai_providers: bool
    services: tuple[str, ...]
    github: str
    rules_pin: str
    manager_pins: dict[str, str]
    vm_label: str
    shared_vm: str
    public_project: str
    public_tree: str

    def has_proxy(self):
        return bool(self.ai_providers or self.services or self.github)

    def scope(self):
        return "shared" if self.shared_vm else "second" if self.vm_label else "project"

    def vm_name(self):
        if self.shared_vm:
            return "roamshare-" + self.shared_vm
        if self.vm_label:
            return "roamname-" + self.vm_label
        return "roamopt-" + token([self.alias, self.mode, str(self.source)])[:12]

    def binding(self):
        authority = [self.public_project, self.public_tree] if self.public_project else []
        if self.shared_vm:
            return token(["shared", self.shared_vm, self.mode, str(self.source), *authority])
        data = list(self._replace(source=str(self.source)))
        # Keep disk bindings from profiles enrolled before the public-project opt-in.
        return token(data if self.public_project else data[:-2] if self.vm_label else data[:-4])


class Prepared(NamedTuple):
    item: Profile
    vm: str
    files: dict[str, str]
    source_identity: Optional[list[int]]
    guest: dict
    template: dict
    proxy_rules: dict
    plan: Plan


def token(value):
    return digest(json.dumps(value, sort_keys=True).encode("utf-8"))


def private_file(path):
    value = safe(path)
    info = value.stat()
    need(info.st_uid == os.getuid() and not info.st_mode & 0o077)
    return value


def identity(path):
    info = path.stat()
    return [info.st_dev, info.st_ino]


def contains(parent, child):
    # APFS is commonly case-insensitive.
    a, b = ([part.casefold() for part in path.parts] for path in (parent, child))
    return b[:len(a)] == a


def validate_profile(alias, config):
    need(type(alias) is str and re.fullmatch(ALIAS, alias), "Invalid profile alias")
    need(isinstance(config, dict) and set(config) <= {
        "mode", "source", "argv", "aiProviders", "services", "github", "rulesPin", "managerPins", "vmName", "sharedVm", "publicProject", "publicTree"
    })
    mode = config.get("mode")
    need(mode in MODES, "Unsupported profile mode")
    source = Path(config["source"]) if "source" in config else None
    need((source is None) == (mode == "ephemeral-empty"),
         "Only the empty microVM profile omits a source")
    ai_providers = config.get("aiProviders", False)
    services = config.get("services", [])
    github = config.get("github", "")
    rules_pin = config.get("rulesPin", "")
    managers = config.get("managerPins", {})
    vm_label, shared_vm = config.get("vmName", ""), config.get("sharedVm", "")
    public_project = config.get("publicProject", "")
    public_tree = config.get("publicTree", "")
    need(type(public_project) is str and type(public_tree) is str, "Invalid public project binding")
    need((not public_project and not public_tree) or
         (mode == "linux-copy" and re.fullmatch(ALIAS, public_project) and FINGERPRINT.fullmatch(public_tree)),
         "A public project binding requires the approved Linux copy profile")
    need(type(vm_label) is str and (not vm_label or re.fullmatch(VM_LABEL, vm_label))
         and type(shared_vm) is str and (not shared_vm or re.fullmatch(VM_LABEL, shared_vm))
         and not (vm_label and shared_vm), "Use one valid named or shared VM label")
    need(not (vm_label or shared_vm) or mode in ("live", "linux-copy"),
         "Named and shared VMs require a persistent Linux profile")
    need(type(ai_providers) is bool and type(services) is list and len(services) <= 10)
    need(all(type(name) is str and re.fullmatch(ALIAS, name) and name not in (*AI_PROVIDERS, "github")
             for name in services) and len(set(services)) == len(services), "Invalid or reserved service name")
    need(type(github) is str and (not github or len(github) <= 140 and re.fullmatch(GITHUB_REPO, github)),
         "GitHub scope must be owner/repository")
    need(type(rules_pin) is str and (not rules_pin or re.fullmatch(r"[a-f0-9]{64}", rules_pin)))
    need(type(managers) is dict and all(name in MANAGERS and type(pin) is str and FINGERPRINT.fullmatch(pin)
                                        for name, pin in managers.items()))
    need(not managers or services or github, "Password managers only supply selected service credentials")
    need(not mode.startswith("ephemeral-") or not (services or github),
         "Upstream ai-tmp supports built-in AI providers only")
    return Profile(alias, mode, source, check_argv(config["argv"]), ai_providers, tuple(services),
                   github, rules_pin, managers, vm_label, shared_vm, public_project, public_tree)


class Profiles:
    """The caller must enforce owner identity and consume a one-time approval ticket."""

    def __init__(self, root: Path, *, local_terminal: bool = False):
        self.local_terminal = local_terminal
        self.root = private(root)
        self.config_path = self.root / "profiles.json"

    def _config(self):
        if not os.path.lexists(self.config_path):
            return {}
        profiles = read(private_file(self.config_path))
        need(type(profiles) is dict and set(profiles) == {"profiles", "gitFingerprint"})
        need(type(profiles["profiles"]) is dict and len(profiles["profiles"]) <= 32)
        return profiles

    def _profiles(self, config):
        profiles = {alias: validate_profile(alias, spec) for alias, spec in sorted(config.get("profiles", {}).items())}
        by_vm = {}
        for item in profiles.values():
            other = by_vm.setdefault(item.vm_name(), item)
            if other.alias != item.alias:
                need(item.shared_vm and item.shared_vm == other.shared_vm
                     and item.source == other.source and item.mode == other.mode
                     and item.public_project == other.public_project and item.public_tree == other.public_tree,
                     "Shared VM profiles must use the same exact project folder, access mode and public authority")
        return profiles

    def list_profiles(self, *, inspect=False):
        config = self._config()
        profiles = self._profiles(config)
        machines = {}
        if inspect and any(item.mode in ("live", "linux-copy") for item in profiles.values()):
            try:
                self._environment(config)
                machines = self._machines()
            except (OSError, KeyError, TypeError, ValueError, subprocess.TimeoutExpired):
                pass
        rows = []
        for item in profiles.values():
            vm = item.vm_name()
            response = {"alias": item.alias, "mode": item.mode, "title": TITLES[item.mode], "scope": item.scope()}
            if not item.mode.startswith("ephemeral-"):
                response["vm"] = vm
            if inspect and item.mode in ("live", "linux-copy"):
                response["repairAvailable"] = False
                row = machines.get(vm)
                if row and row.get("status") == "Broken":
                    try:
                        self._repair_snapshot(item, vm, row, "Broken")
                        self._proxy_rules(item)
                        response["repairAvailable"] = True
                    except (OSError, KeyError, TypeError, ValueError, subprocess.TimeoutExpired):
                        pass
            rows.append(response)
        return rows

    def _environment(self, config=None):
        core = read(private_file(self.root / "vault.json"))
        need(core["base"] == "vault-base", "Optional profiles require a dedicated production Vault")
        self.upstream = Path(core["upstream"])
        self.volume = Path(core["volume"])
        self.bundle = Path(core["bundle"])
        self.lima = self.volume / "lima"
        self.home = Path(core["home"])
        self.services = Path(core["services"])
        self.public_projects = core.get("projects", {})
        self.tools = [Path(part) for part in core["path"].split(":")]
        need(all(path.is_absolute() for path in self.tools))
        need(self.volume.parent == Path("/Volumes") and re.fullmatch(r"[\w-]+", self.volume.name))
        need(self.lima.resolve() == self.lima and self.lima.is_dir())
        need(self.volume.is_mount(), "Unlock this dedicated encrypted volume locally")
        disk = plistlib.loads(subprocess.check_output(
            ["/usr/bin/hdiutil", "info", "-plist"], env={"PATH": "/usr/bin:/bin"}, timeout=12))
        matches = [item for item in disk["images"]
                   if any(e.get("mount-point") == str(self.volume) for e in item["system-entities"])]
        need(len(matches) == 1 and matches[0].get("image-encrypted") is True
             and matches[0].get("image-path") == str(self.bundle.resolve()), "Wrong encrypted volume")
        expected = {"shell/ai-sandbox.zsh", "bin/ai-sandbox", "bin/ai-proxy",
                    "bin/ai_vault_activity.py", "bin/ai-vault-stage.py", "config/copy-excludes"}
        need(set(core["pins"]) == expected)
        for name, signature in core["pins"].items():
            need(digest(safe(self.upstream / name).read_bytes()) == signature, "AI Vault check failed")
        need(digest(safe(self.upstream / GIT_FINGERPRINT).read_bytes()) == (self._config() if config is None else config)["gitFingerprint"])
        settings = self.root / "profile-upstream-settings.json"
        private(self.root)
        need(not os.path.lexists(settings), "Optional profiles require isolated default activity settings")
        self.env = {
            "HOME": str(self.home), "USER": core["user"], "LOGNAME": core["user"],
            "PATH": core["path"], "LANG": "en_US.UTF-8", "SSL_CERT_FILE": "/etc/ssl/cert.pem",
            "AI_VAULT_HOME": str(self.upstream), "AI_VAULT_VOL": str(self.volume),
            "AI_VAULT_BUNDLE": str(self.bundle), "AI_VAULT_LIMA": str(self.lima),
            "LIMA_HOME": str(self.lima), "AI_VAULT_RSYNC": core["rsync"],
            "AI_VAULT_SERVICES": str(self.services), "AI_VAULT_MODE": "project",
            "AI_VAULT_SETTINGS": str(settings),
        }
        return token(core)

    def _source_scratch(self, vm):
        root = private(self.root) / "profile-sources"
        path = root / vm
        need(path.resolve() == path and not contains(Path("/System"), path) and not contains(path, self.home),
             "Invalid private host copy scratch path")
        restricted = (".ssh", ".aws", ".azure", ".gnupg", ".kube", ".docker",
                      ".config/gcloud", ".config/gh", ".config/op", "Library")
        for protected in (self.volume, self.lima, self.bundle, self.upstream, self.services,
                          *(self.home / location for location in restricted)):
            location = protected.resolve()
            need(not contains(path, location) and not contains(location, path),
                 "Copy scratch must be outside the encrypted Vault and protected tools")
        if os.path.lexists(root):
            private(root)
        return path

    def _copy_target(self, vm):
        scratch = self._source_scratch(vm)
        target = scratch / "source"
        need(not os.path.lexists(scratch), "The private host copy scratch is already in use; check it locally")
        marker = self.lima / vm / ".copy-source"
        if os.path.lexists(marker):
            need(safe(marker).read_text().rstrip("\n") == str(target),
                 "This copy VM is bound to another source path. Use a fresh named copy or recover the old workspace locally.")
        return target

    @contextmanager
    def _mirror(self, vm, files):
        target = self._copy_target(vm)
        scratch = target.parent
        scratch.parent.mkdir(mode=0o700, exist_ok=True)
        private(scratch.parent)
        scratch.mkdir(mode=0o700)
        stamp = identity(scratch)
        try:
            materialize(target, files)
            yield target
        finally:
            need(identity(private(scratch)) == stamp, "Private copy scratch changed; inspect it locally")
            shutil.rmtree(scratch)

    def _files(self, item):
        source = item.source
        if source is None:
            return {}
        need(source.is_absolute() and source.resolve() == source and source.is_dir()
             and not contains(Path("/System"), source)
             and len(source.parts) >= 4 and source.stat().st_uid == os.getuid())
        for part in source.parts:
            need(not part.startswith(".") and part.casefold() != "library"
                 and ":" not in part and not any(ord(chr_) < 32 or ord(chr_) == 127 for chr_ in part))
        for protected in (self.home, Path.home()):
            need(not contains(source, protected) and source != protected)
        protected = [self.root, self.upstream, self.volume, self.bundle, self.services, HERE, *self.tools,
                     Path(self.env["AI_VAULT_RSYNC"])]
        for path in protected:
            need(not contains(source, path.resolve()) and not contains(path.resolve(), source))
        if item.public_project:
            record = self.public_projects.get(item.public_project)
            need(type(record) is dict and record.get("chatgptRelay") is True
                 and record.get("publicTree") == item.public_tree and record.get("source") == str(source),
                 "Linux copy must match its prior public project enrollment")
        # A live mount exposes the original tree, so no filename may be silently omitted.
        files = scan(source, source=item.mode not in LIVE_MODES)
        if item.public_project:
            need(token(manifest(files)) == item.public_tree, "Approved public project files changed")
        else:
            need(len(files) <= 256, "Optional profiles accept up to 256 reviewed files")
        return files

    def _proxy_rules(self, item, *, enrollment=False):
        """Freeze only the explicitly selected local rules, using the upstream validator."""
        if not (item.services or item.github):
            return {}, []
        source_rules = {}
        if os.path.lexists(self.services):
            policy = safe(self.services)
            meta = policy.stat()
            need(meta.st_uid == os.getuid() and not meta.st_mode & 0o022 and meta.st_size <= 262144,
                 "Service rules must be owner-controlled")
            source_rules = read(policy)
            need(type(source_rules) is dict)
        projected = {}
        selected_managers = {}
        for name in (*item.services, *(("github",) if item.github else ())):
            spec = source_rules.get(name, {}) if name == "github" else source_rules.get(name)
            need(type(spec) is dict, "Selected service must be defined locally")
            spec = dict(spec)
            if "key_command" in spec:
                protected = [self.root, self.volume, self.upstream]
                if item.source is not None:
                    protected.append(item.source)
                def blocked(path):
                    return any(contains(parent, path) or contains(path, parent) for parent in protected)
                spec["key_command"], selected_managers[name] = resolve_command(
                    spec["key_command"], item.manager_pins, home=self.home,
                    path=self.env["PATH"], blocked=blocked)
            if name == "github":
                need(set(spec) <= {"key_command"}, "GitHub's built-in route list is used unchanged")
            else:
                need(type(spec.get("url")) is str and len(spec["url"]) <= 240)
                need(type(spec.get("allow")) is list and len(spec["allow"]) <= 32
                     and all(type(route) is str and len(route) <= 200 for route in spec["allow"]))
            projected[name] = spec
        # The same pinned Python implementation handles route and URL syntax in production.
        validator = (
            "import json, runpy, sys, tempfile\n"
            "api = runpy.run_path(sys.argv[1])\n"
            "d = json.load(sys.stdin)\n"
            "with tempfile.NamedTemporaryFile(mode='w') as f:\n"
            "    json.dump(d['rules'], f); f.flush()\n"
            "    api['load_services'](d['github'], d['names'], f.name)\n"
            "print(json.dumps(api['GITHUB_ALLOW'] if d['github'] else []))\n"
        )
        details = {"rules": projected, "names": item.services, "github": item.github}
        github_routes = json.loads(self._checked(
            ["python3", "-I", "-B", "-c", validator, self.upstream / "bin/ai-proxy"],
            stdin=json.dumps(details).encode()))
        need(set(selected_managers.values()) == set(item.manager_pins),
             "Specify manager digests only for selected credential commands")
        fingerprint = token(projected)
        need(enrollment or item.rules_pin == fingerprint, "Service rules changed after local enrollment")
        scopes = []
        def source(name):
            manager = MANAGERS.get(selected_managers.get(name))
            return f"Host credential source · {manager or 'macOS Keychain'}"

        if item.github:
            scopes.extend([f"GitHub repository {item.github} · " + ", ".join(github_routes), source("github")])
        for name in item.services:
            definition = projected[name]
            scopes.extend([f"{name} → {definition['url']} · " + ", ".join(definition["allow"]), source(name)])
        if any(manager in {"op", "pass-cli"} for manager in selected_managers.values()):
            scopes.append("The host password manager may contact its own service to retrieve the credential.")
        if "keepassxc-cli" in selected_managers.values():
            scopes.append("Run this profile in the owner terminal so KeePassXC can prompt to unlock its database.")
        return projected, scopes

    def _command(self, args, cwd=None, env=None, stdin=None, timeout=45, terminal=False):
        # Drain process output without giving a guest an unbounded host log.
        maximum = 2 * 1024 * 1024
        deadline = time.monotonic() + timeout
        args = [str(arg) for arg in args]
        with subprocess.Popen(args, cwd=cwd or self.root, env=env or self.env,
                              stdin=None if terminal else subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=None if terminal else subprocess.STDOUT) as command:
            if not terminal:
                try:
                    command.stdin.write(stdin or b"")
                    command.stdin.close()
                except BrokenPipeError:
                    pass
            output = bytearray()
            try:
                with selectors.DefaultSelector() as selector:
                    selector.register(command.stdout, selectors.EVENT_READ)
                    while selector.select(max(0, deadline - time.monotonic())):
                        chunk = os.read(command.stdout.fileno(), 65536)
                        if not chunk:
                            return command.wait(timeout=max(0, deadline - time.monotonic())), bytes(output)
                        need(len(output) + len(chunk) <= maximum, "Profile output exceeded the limit")
                        output.extend(chunk)
                        if time.monotonic() >= deadline:
                            break
                raise TimeoutError("Profile command timed out")
            except (OSError, subprocess.TimeoutExpired, ValueError):
                # This process is ours. The instance may survive an interrupted guest command.
                command.terminate()
                try:
                    command.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    command.kill()
                    command.wait()
                raise

    def _checked(self, args, **kwargs):
        code, output = self._command(args, **kwargs)
        need(code == 0, "AI Vault profile prerequisite failed")
        return output.decode("utf-8")

    def _machines(self):
        rows = self._checked(["limactl", "list", "--json"]).splitlines()
        machines = {}
        for line in rows:
            row = json.loads(line)
            name = row["name"]
            need(name not in machines, "Ambiguous VM identity")
            machines[name] = row
        return machines

    def _validate_vm(self, row, *, mode, template=False, mount=None, inspect_broken=False):
        cfg = row["config"]
        need(cfg["vmType"] == "vz" and cfg["arch"] == "aarch64"
             and cfg["os"] == ("Darwin" if mode == "macos" else "Linux")
             and (row["status"] in ("Stopped", "Running") or
                  (inspect_broken and row["status"] == "Broken" and mode in ("live", "linux-copy"))))
        if template:
            need(row["status"] == "Stopped", "Golden template must be stopped")
            need(not any((self.lima / row["name"]).glob(".copy-*")), "Use a clean golden template")
        need(cfg["networkOpts"]["hostLoopback"] is False and not cfg.get("networks")
             and not cfg.get("additionalDisks") and not cfg.get("blockDevices"))
        mounts = cfg.get("mounts") or []
        if mount and not template:
            need(len(mounts) == 1
                 and mounts[0].get("location") == str(mount)
                 and mounts[0].get("writable") is True
                 and mounts[0].get("mountPoint") in (None, "", str(mount)))
        else:
            need(not mounts)
        if mode == "macos":
            guest_home = cfg.get("user", {}).get("home", "")
            need(cfg.get("plain") is True and (template or not cfg.get("propagateProxyEnv"))
                 and re.fullmatch(r"/Users/[A-Za-z0-9_-][A-Za-z0-9_.-]{0,127}", guest_home))
        if not template:
            need(cfg["propagateProxyEnv"] is False)
            need(not any(cfg["ssh"].get(k) for k in ("forwardAgent", "loadDotSSHPubKeys", "forwardX11")))
            forwards = cfg.get("portForwards")
            need(1 <= len(forwards or []) <= 2 and forwards[0] == forwards[-1] and forwards[0].get("ignore") is True
                 and forwards[0].get("proto") == "any"
                 and forwards[0].get("guestPortRange") == [1, 65535])
        instance = self.lima / row["name"]
        need(instance.resolve() == instance)
        config = safe(instance / "lima.yaml")
        disk_name = "disk" if (instance / "disk").is_file() else "diffdisk"
        disk = safe(instance / disk_name)
        if template and mode == "macos":
            safe(instance / ".ready")
        return {"state": row["status"], "disk": identity(disk), "configuration": digest(config.read_bytes())}

    def _profile_dir(self, vm):
        return self.volume / "roam-profiles" / vm

    def _repair_snapshot(self, item, vm, row, expected):
        need(item.mode in ("live", "linux-copy") and item.vm_name() == vm
             and row.get("name") == vm and row.get("status") == expected,
             "Repair requires this exact enrolled Linux machine and state")
        area = private(self._profile_dir(vm))
        marker = private_file(area / "identity.json")
        binding = read(marker)
        need(binding["profile"] == item.binding(), "Repair target is not the enrolled profile")
        current = self._validate_vm(row, mode=item.mode, mount=item.source if item.mode == "live" else None,
                                    inspect_broken=True)
        need(current["disk"] == binding["disk"], "Repair target has a different disk")
        instance = private(self.lima / vm)
        boot_session = instance / "boot-session.tmp"
        session = None
        if os.path.lexists(boot_session):
            session_file = safe(boot_session)
            need(session_file.stat().st_size <= 256, "Unexpected Lima boot session record")
            session = digest(session_file.read_bytes())
        current.update(directory=identity(instance), companion=identity(area), binding=digest(marker.read_bytes()),
                       parsedConfiguration=token(row["config"]), bootSession=session)
        return current

    def _container(self):
        path = shutil.which("container", path=self.env["PATH"] + ":/usr/local/bin")
        need(path is not None, "Apple Container is required for the throwaway profile")
        exe = Path(path).resolve(strict=True)
        need(exe.is_file() and os.access(exe, os.X_OK))
        self._checked([exe, "system", "status"])
        image = self._checked([exe, "image", "inspect", LOCAL_IMAGE])
        info = json.loads(image)
        need(isinstance(info, list) and len(info) == 1,
             "Prepare the local ai-ephemeral image through AI Vault first")
        metadata = exe.stat()
        return exe, token([str(exe), metadata.st_dev, metadata.st_ino, metadata.st_ctime_ns, info])

    def _prepare(self, alias, action):
        need(action in ("run", "stop", "pull", "repair"), "Invalid profile action")
        config = self._config()
        profiles = self._profiles(config)
        need(re.fullmatch(ALIAS, alias) and alias in profiles, "Profile is not enrolled")
        item = profiles[alias]
        core_token = self._environment()
        uses_source = action in ("run", "pull")
        source_identity = identity(item.source) if item.source and uses_source else None
        files = self._files(item) if uses_source else {}
        if source_identity is not None:
            need(source_identity == identity(item.source), "The source directory changed during review")
        is_tmp = item.mode.startswith("ephemeral-")
        need(not is_tmp or action == "run")
        need(action != "pull" or item.mode in COPY_MODES)
        need(action != "repair" or item.mode in ("live", "linux-copy"),
             "Repair is available only for persistent Linux profiles")
        vm = item.vm_name()
        if uses_source and item.mode in (*COPY_MODES, "ephemeral-copy"):
            self._copy_target(vm)
        # Rule verification is read-only. Repair neither provisions nor starts a credential proxy.
        proxy_rules, scopes = self._proxy_rules(item) if action in ("run", "repair") else ({}, [])
        guest = {}
        template = {}
        image = None
        if is_tmp:
            self.container, image = self._container()
            need(item.source is None or not contains(item.source, self.container),
                 "Keep the host Container executable outside the project")
        else:
            machines = self._machines()
            row = machines.get(vm)
            if action == "repair":
                need(row is not None, "Enrolled repair target was not found")
                guest = self._repair_snapshot(item, vm, row, "Broken")
            elif row:
                sealed = read(private_file(self._profile_dir(vm) / "identity.json"))
                need(sealed["profile"] == item.binding(), "Profile binding mismatch")
                if item.shared_vm and uses_source:
                    need(sealed["sourceIdentity"] == source_identity, "Shared project folder was replaced after binding")
                guest = self._validate_vm(row, mode=item.mode, mount=item.source if item.mode == "live" else None)
                need(guest["disk"] == sealed["disk"], "Existing VM has a different disk")
            else:
                need(not os.path.lexists(self.lima / vm) and action == "run")
            if action in ("stop", "pull"):
                need(guest["state"] == "Running")
            if action == "run" and not guest:
                base = "vault-base-macos" if item.mode == "macos" else "vault-base"
                need(base in machines, "Prepare the upstream golden template locally first")
                template = self._validate_vm(machines[base], mode=item.mode, template=True)
            if action == "pull":
                marker = safe(self.lima / vm / ".copy-generation")
                guest["generation"] = marker.read_text().strip()
        current = {"profile": item._asdict(), "core": core_token, "guest": guest, "template": template,
                   "files": manifest(files), "image": image, "action": action, "sourceIdentity": source_identity,
                   "proxyRules": proxy_rules}
        # Absolute source path stays in the private machine fingerprint, never in an RPC response.
        current["profile"]["source"] = str(item.source)
        summary = [f"{TITLES[item.mode]} · {item.alias}"]
        if item.shared_vm:
            summary.append(f"Shared VM {vm}. Its state is retained across approved sessions for this exact project.")
        elif item.vm_label:
            summary.append(f"Independent named VM {vm}. Other VMs keep separate state.")
        if action == "run":
            summary.append("Configured guest command: " + shlex.join(item.argv))
            if item.mode in LIVE_MODES:
                summary.append("The VM gets write access to the entire enrolled folder. Files can change immediately. Use a dedicated, vetted folder with no secrets or host-executed code.")
            elif item.mode in COPY_MODES:
                if item.mode == "macos":
                    summary.append("Requires a locally prepared macOS base and enough memory and disk space.")
                summary.append("Uses a staged copy and no host filesystem mounts. Pull changes separately for review.")
            else:
                summary.append("Uses the existing local ai-ephemeral image. The temporary VM is removed when its command exits.")
                if item.source:
                    summary.append("The guest can write to a separate reviewed project copy. Source files remain in place.")
            if item.mode in (*COPY_MODES, "ephemeral-copy"):
                summary.append("An owner-only host scratch folder outside the encrypted Vault briefly holds the source copy.")
            if item.mode == "ephemeral-live":
                summary.append("The existing local ai-ephemeral VM is removed when its command exits.")
            if item.ai_providers:
                summary.append("Model proxy — all configured macOS Keychain providers among " + ", ".join(AI_PROVIDERS)
                               + ". Requests may send project data and incur charges.")
            if scopes:
                summary.extend(["Credential proxy scopes", *scopes])
                if any(not route.startswith("GET ") for name in item.services for route in proxy_rules[name]["allow"]):
                    summary.append("The enabled write routes can change remote data.")
            if item.has_proxy():
                summary.append("AI Vault holds the underlying keys on the Mac and issues a temporary guest token. Its rules do not restrict other guest networking.")
            else:
                summary.append("Credential proxy is off. Guest code may still have network access.")
            if files:
                if item.public_project:
                    shown = list(files)[:128]
                    summary.extend(["", f"{len(files)} files from approved public project {item.public_project}",
                                    "Manifest SHA-256 " + item.public_tree, *shown])
                    if len(files) > len(shown):
                        summary.append(f"{len(files) - len(shown)} additional files covered by the approved manifest.")
                else:
                    summary.extend(["", f"{len(files)} files", *files])
        elif action == "pull":
            summary.append("Stage a checked snapshot for local review. This operation never applies it to the enrolled source.")
            summary.append("An owner-only host scratch folder outside the encrypted Vault briefly holds the source baseline.")
            summary.append(f"Target VM: {vm}")
        elif action == "repair":
            summary.append(f"Lima reports {vm} as Broken. AI Vault will force-stop only this VM. "
                           "Unsaved work can be lost. The existing disk is kept. "
                           "You can start it separately after repair.")
        else:
            summary.append(f"Stop {vm}. Its disk is retained.")
        return Prepared(item, vm, files, source_identity, guest, template, proxy_rules, {
            "title": f"{action.title()} {item.alias}",
            "body": "\n".join(summary),
            "key": token(current),
        })

    def plan(self, alias: str, action: Action) -> Plan:
        return self._prepare(alias, action).plan

    def execute(self, alias: str, action: Action, key: str) -> Outcome:
        work = self._prepare(alias, action)
        need(work.plan["key"] == key, "The profile changed after review")
        if action == "run" and "keepassxc-cli" in work.item.manager_pins:
            need(self.local_terminal and os.isatty(0) and os.isatty(2), "Run KeePassXC from the owner terminal")
        return self._perform(work, action)

    def _ensure_layout(self, vm):
        shared = self.volume / "roam-profiles"
        shared.mkdir(mode=0o700, exist_ok=True)
        private(shared)
        item = shared / vm
        item.mkdir(mode=0o700, exist_ok=True)
        private(item)
        reviews = item / "reviews"
        reviews.mkdir(mode=0o700, exist_ok=True)
        private(reviews)
        return item, reviews

    def _clone(self, work, area):
        item = work.item
        base = "vault-base-macos" if item.mode == "macos" else "vault-base"
        changes = (
            '.ssh.loadDotSSHPubKeys=false | .ssh.forwardAgent=false | .ssh.forwardX11=false | '
            '.networkOpts.hostLoopback=false | .propagateProxyEnv=false | '
            '.portForwards=[{"guestIP":"0.0.0.0","proto":"any","ignore":true}]'
        )
        if item.mode != "macos":
            changes += ' | .vmOpts.vz.rosetta.enabled=false | .vmOpts.vz.rosetta.binfmt=false'
        mount = ["--mount-only", f"{item.source}:w"] if item.mode == "live" else ["--mount-none"]
        self._checked(["limactl", "clone", base, work.vm, "--start=false", "--set", changes, *mount], timeout=145)
        current = self._validate_vm(self._machines()[work.vm], mode=item.mode,
                                    mount=item.source if item.mode == "live" else None)
        need(current["state"] == "Stopped" and current["disk"] != work.template["disk"])
        save(area / "identity.json", {"profile": item.binding(), "disk": current["disk"],
                                     "sourceIdentity": work.source_identity})

    def _perform(self, work, action):
        item = work.item
        if action == "repair":
            area = private(self._profile_dir(work.vm))
            reviews = area / "reviews"
        else:
            area, reviews = self._ensure_layout(work.vm)
        env = dict(self.env, TMPDIR=str(area) + "/", ROAM_PROFILE_SHARED="1" if item.shared_vm else "0")
        with ExitStack() as stack:
            if action == "run" and item.has_proxy():
                scopes = ",".join((*item.services, *(("github",) if item.github else ())))
                env.update(ROAM_PROFILE_AI=str(int(item.ai_providers)), ROAM_PROFILE_SERVICES=",".join(item.services),
                           ROAM_PROFILE_GITHUB=item.github, ROAM_PROFILE_SCOPES=scopes,
                           ROAM_PROFILE_GUARD=safe(HERE / "guest-proxy.sh").read_text())
                if work.proxy_rules:
                    directory = stack.enter_context(tempfile.TemporaryDirectory(prefix="rules-", dir=area))
                    rules = Path(directory) / "services.json"
                    save(rules, work.proxy_rules)
                    env["AI_VAULT_SERVICES"] = str(rules)
            return self._execute_operation(work, action, area, reviews, env, stack)

    def _execute_operation(self, work, action, area, reviews, env, stack):
        item = work.item
        action_script = ["/bin/zsh", "-f", HERE / "action.zsh"]
        if item.mode.startswith("ephemeral-"):
            env["ROAM_CONTAINER"] = str(self.container)
            if item.has_proxy():
                setup = [env["ROAM_PROFILE_AI"], env["ROAM_PROFILE_SCOPES"], *item.argv]
                script = ("set -- " + shlex.join(setup) + "\n" + env["ROAM_PROFILE_GUARD"]).encode()
            else:
                script = ("exec " + shlex.join(item.argv) + "\n").encode()
            if item.mode == "ephemeral-copy":
                # Give upstream only the verified snapshot. Its separate writable copy stays in the Vault.
                current = self._files(item)
                need(identity(item.source) == work.source_identity and manifest(current) == manifest(work.files),
                     "Project changed after approval")
                mirror = stack.enter_context(self._mirror(work.vm, current))
                known = set(area.glob("ai-tmp-copy.*"))
                code, _ = self._command(action_script + [item.mode], cwd=mirror,
                                        env=env, stdin=script, timeout=180)
                staged = set(area.glob("ai-tmp-copy.*")) - known
                need(len(staged) <= 1, "Unexpected temporary copy state")
                if staged:
                    source = private(staged.pop())
                    review = throwaway_reviews.seal(source, reviews, item.alias, current)
                    return {"status": "Finished" if code == 0 else "Failed", "code": code,
                            "text": "The temporary project copy was retained for local review.", "review": review}
            else:
                cwd = area
                if item.mode == "ephemeral-live":
                    files = self._files(item)
                    need(identity(item.source) == work.source_identity and manifest(files) == manifest(work.files),
                         "Project changed after approval")
                    cwd = item.source
                code, _ = self._command(action_script + [item.mode], cwd=cwd, env=env, stdin=script, timeout=180)
            return {"status": "Finished" if code == 0 else "Failed", "code": code,
                    "text": "The throwaway guest command exited."}

        if action == "repair":
            row = self._machines()[work.vm]
            need(self._repair_snapshot(item, work.vm, row, "Broken") == work.guest,
                 "Repair target changed after review")
            self._checked(action_script + [item.mode + "-repair", work.vm], env=env, timeout=90)
            checked = self._repair_snapshot(item, work.vm, self._machines()[work.vm], "Stopped")
            keys = ("directory", "companion", "disk", "configuration", "parsedConfiguration", "binding")
            need(all(checked[name] == work.guest[name] for name in keys), "Repair did not preserve the enrolled disk")
            return {"status": "Stopped", "text": f"{work.vm} stopped with its enrolled disk retained. Start it separately."}

        if action == "stop":
            self._checked(action_script + [item.mode + "-stop", work.vm], env=env, timeout=90)
            row = self._machines()[work.vm]
            checked = self._validate_vm(row, mode=item.mode, mount=item.source if item.mode == "live" else None)
            need(checked["state"] == "Stopped" and checked["disk"] == work.guest["disk"])
            return {"status": "Stopped", "text": "The project VM stopped. Its disk was retained."}

        files = self._files(item)
        need(identity(item.source) == work.source_identity and manifest(files) == manifest(work.files),
             "Project changed after approval")
        if item.mode in COPY_MODES:
            new_manifest = manifest(files)
            baseline = area / "source.json"
            if not work.guest:
                save(baseline, new_manifest)
            need(new_manifest == read(private_file(baseline)), "The source differs from the original copy")
            mirror = stack.enter_context(self._mirror(work.vm, files))
        else:
            mirror = item.source

        if action == "pull":
            review = secrets.token_hex(12)
            out = reviews / review
            self._checked(action_script + [item.mode + "-pull", work.vm, out], cwd=mirror, env=env, timeout=125)
            self._verify_copy_review(work.vm, mirror, out)
            if item.public_project:
                scan(out / "files")
            return {"status": "Staged", "text": "The upstream receipt passed. Review the snapshot locally.", "review": review}

        if not work.guest:
            self._clone(work, area)
        # The same pinned upstream command starts or resumes this named clone.
        code, _ = self._command(action_script + [item.mode + "-run", work.vm, *item.argv], cwd=mirror,
                                env=env, timeout=260 if item.manager_pins else 180,
                                terminal="keepassxc-cli" in item.manager_pins)
        row = self._machines()[work.vm]
        final = self._validate_vm(row, mode=item.mode, mount=item.source if item.mode == "live" else None)
        need(final["disk"] == read(private_file(area / "identity.json"))["disk"])
        return {"status": "Finished" if code == 0 else "Failed", "code": code,
                "text": f"The project command exited with status {code}. The VM is {final['state'].lower()}."}

    def _verify_copy_review(self, vm, mirror, out):
        private(out)
        result = self._checked(["python3", "-I", "-B", self.upstream / "bin/ai-vault-stage.py",
                                "check", out, mirror], timeout=45)
        need(result.strip() == str(self.lima / vm), "Invalid AI Vault review receipt")

    def review_path(self, alias, review):
        """Local CLI only. Paths and unfiltered review contents do not go to Roam."""
        need(re.fullmatch(REVIEW, review), "Invalid review identifier")
        config = self._config()
        profiles = self._profiles(config)
        need(alias in profiles)
        item = profiles[alias]
        self._environment()
        vm = item.vm_name()
        area = self._profile_dir(vm)
        path = private(area / "reviews" / review)
        if item.mode in COPY_MODES:
            sealed = read(private_file(area / "identity.json"))
            need(sealed["profile"] == item.binding(), "Profile binding mismatch")
            if item.shared_vm:
                need(sealed["sourceIdentity"] == identity(item.source), "Shared project folder was replaced after binding")
            self._verify_copy_review(vm, self._copy_target(vm), path)
            if item.public_project:
                self._files(item)
                scan(path / "files")
            return path / "files"
        need(item.mode == "ephemeral-copy")
        throwaway_reviews.inspect(path, alias)
        return path / "files"

    def _apply_destination(self, alias, review, destination):
        need(self.local_terminal, "Apply is only offered in the local owner terminal")
        files = self.review_path(alias, review)
        item = validate_profile(alias, self._config()["profiles"][alias])
        need(item.mode == "ephemeral-copy" and item.source is not None, "Only throwaway-copy reviews can be applied here")
        # Reuse trusted folder guards. No link, settings directory, broad or hidden destination.
        destination_item = item._replace(source=destination, mode="live")
        self._files(destination_item)
        need(not contains(destination, item.source) and not contains(item.source, destination),
             "Use an independent disposable destination, separate from the enrolled source")
        return files.parent

    def apply_plan(self, alias, review, destination):
        path = self._apply_destination(alias, review, destination)
        key, changes, _ = throwaway_reviews.plan_apply(path, alias, destination)
        return key, changes

    def apply_review(self, alias, review, destination, key):
        path = self._apply_destination(alias, review, destination)
        return throwaway_reviews.apply(path, alias, destination, key)


def enroll(root, alias, mode, source, argv, *, ai_providers=False, services=None, github="", manager_pins=None,
           vm_name="", shared_vm="", public_project=""):
    """Stage enrollment locally. Installation and image provisioning are upstream operations."""
    host = Profiles(root)
    with folder(root, lock=True):
        core = read(private_file(root / "vault.json"))
        upstream = Path(core["upstream"])
        marker = digest(safe(upstream / GIT_FINGERPRINT).read_bytes())
        config = host._config() or {"profiles": {}, "gitFingerprint": marker}
        need(marker == config["gitFingerprint"] and alias not in config["profiles"]
             and len(config["profiles"]) < 32, "Profile already exists or upstream changed")
        data = {"mode": mode, "argv": argv, "aiProviders": ai_providers,
                "services": [] if services is None else services, "github": github,
                "managerPins": {} if manager_pins is None else manager_pins,
                "vmName": vm_name, "sharedVm": shared_vm}
        if public_project:
            need(mode == "linux-copy" and re.fullmatch(ALIAS, public_project),
                 "Public enrollment requires an existing Linux copy alias")
            approved = core.get("projects", {}).get(public_project)
            need(type(approved) is dict and approved.get("chatgptRelay") is True
                 and type(approved.get("publicTree")) is str and FINGERPRINT.fullmatch(approved["publicTree"]),
                 "Use an existing owner-approved public project")
            data.update(publicProject=public_project, publicTree=approved["publicTree"])
        if source:
            supplied = Path(os.path.abspath(source))
            need(supplied.resolve() == supplied, "Use a folder path with no symbolic links")
            data["source"] = str(supplied)
        item = validate_profile(alias, data)
        # A staged enrollment is validated against the actual volume, source and host tools.
        config["profiles"][alias] = data
        host._profiles(config)
        host._environment(config)
        host._files(item)
        rules, _ = host._proxy_rules(item, enrollment=True)
        if rules:
            data["rulesPin"] = token(rules)
        save(host.config_path, config)
