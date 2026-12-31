"""Allowlisted owner actions. Secrets, prompts, terminal arguments and output stay local."""
import os,sys,importlib.util,re,stat,shutil,shlex
from contextlib import contextmanager
from pathlib import Path
from engine import digest, safe, need, private, read

TERMINAL={
    "opencode-copy":"OpenCode · isolated project copy", "opencode":"OpenCode · writable host folder",
    "shell":"Linux terminal · writable host folder", "second":"Choose a second project VM",
    "shared":"OpenCode · shared VM", "github":"Choose a GitHub repository for read access",
    "once":"Start a one-off session", "pull":"Stage an upstream project copy",
    "pull-apply":"Review and apply an upstream snapshot locally",
    "tmp":"Throwaway Linux · empty", "tmp-copy":"Throwaway Linux · project copy",
    "tmp-live":"Throwaway Linux · writable host folder", "tmp-shell":"Throwaway Linux · shell",
    "macos":"Experimental macOS · project copy", "macos-pull":"Stage a macOS project copy",
    "refresh-copy":"Archive and refresh an isolated guest copy",
    "rebind":"Rebind a Linux VM to a writable host folder",
    "excludes":"Show the upstream copy exclusions",
}
KEYS={"openai":"OpenAI","anthropic":"Anthropic","gemini":"Gemini","openrouter":"OpenRouter",
      "ollama":"Ollama Cloud","github":"GitHub"}
LINUX = {
    "list": "List Linux Vault VMs",
    "setup": "Set up the Linux base template",
    "upgrade": "Upgrade the Linux base and throwaway image",
    "stop": "Stop a Linux Vault VM",
    "stop-all": "Stop all Linux Vault VMs",
    "repair": "Repair a broken Linux Vault VM",
    "delete": "Delete a stopped Linux Vault VM",
}
MACHINE_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
PROTECTED_BASES = {"vault-base", "vault-base-macos", "vault-pilot"}
RISKY_TERMINAL = {
    "refresh-copy": ("vault --refresh-copy", "Refresh copy", "The current guest workspace, including unpulled changes, "
                     "will be archived and replaced with the selected Mac folder. Stop active agents first. "
                     "The Terminal command also asks you to type REPLACE."),
    "rebind": ("vault --rebind", "Rebind VM", "A running VM may be stopped so its folder or mount mode can change. "
               "The selected Mac folder will be mounted read-write, so the guest can edit or delete its files."),
}
INVENTORY_STATES = {"Running", "Stopped", "Broken", "Uninitialized", "Installing", "Unknown"}
INVENTORY_LIMIT = 128


def choices(state):
    if state=="Locked":return [{"id":"unlock","label":"Unlock the encrypted volume"}]
    basic=[dict(id="linux/list",label=LINUX["list"]),dict(id="keys/list",label="Check Keychain status")]
    if state=="Broken":return basic+[dict(id="linux/repair-current",label="Repair this VM")]
    if state not in ("New","Running","Stopped"):return []
    items=basic+[dict(id="linux/stop-running",label="Stop running project VMs")]
    items.extend(dict(id="linux/"+k,label=v) for k,v in LINUX.items() if k!="list")
    items.extend(dict(id="terminal/"+k,label=v) for k,v in TERMINAL.items())
    for k,v in KEYS.items():
        items.extend([dict(id="key-set/"+k,label="Save "+v+" key in Keychain"),
                      dict(id="key-remove/"+k,label="Remove "+v+" key from Keychain")])
    return items

def approved_target(state,selector):
    need(type(selector) is str)
    item=next((row for row in choices(state) if row["id"]==selector),None)
    need(item is not None)
    action,_,target=item["id"].partition("/")
    return action,target,item["label"]

def load(src,name,expected):
    path=safe(src/"bin"/(name+".py"))
    data=path.read_bytes()
    need(digest(data)==expected and name not in sys.modules)
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec)
    sys.modules[name]=module
    try:
        exec(compile(data,str(path),"exec"),module.__dict__)
    except BaseException:
        del sys.modules[name]
        raise
    return module

def invoke(v,selector):
    need(sys.platform=="darwin" and v.base=="vault-base" and v.c.get("desktop"))
    action,target,label=approved_target(v.status(inspect_broken=True)["state"],selector)
    if action=="keys" and target=="list":
        from key_status import inventory
        return {"opened":True,"inventory":inventory(v)}
    if action=="linux":need(target in LINUX)
    if action=="linux" and target=="list":
        return {"opened":True,"inventory":list_linux(v)}
    # This helper runs in a fresh isolated Python interpreter per request.
    env = desktop_environment(v)
    os.environ.clear()
    os.environ.update(env)
    load(v.src,"ai_vault_activity",v.c["pins"]["bin/ai_vault_activity.py"])
    m=load(v.src,"ai_vault_actions",v.c["desktop"]["bin/ai_vault_actions.py"])
    response=request(v,m,action,target,label)
    if action in ("key-set","key-remove"):
        from key_status import present
        saved=present(v,target)
        if saved is None or saved != (action=="key-set"):
            response["summary"]=KEYS[target]+" Keychain change unconfirmed. Check Keychain on the server Mac."
        else:
            response["summary"]=KEYS[target]+(" key saved in Keychain." if saved else " key removed from Keychain.")
    return response

def list_linux(v):
    """Render read-only Lima metadata without paths, mounts or other free text."""
    rows = []
    for name, row in v.machines().items():
        if type(name) is not str or not MACHINE_NAME.fullmatch(name) or not isinstance(row, dict):
            continue
        config = row.get("config")
        if row.get("name") != name or not isinstance(config, dict) or config.get("os") != "Linux":
            continue
        status = row.get("status")
        if type(status) is not str or status not in INVENTORY_STATES:
            status = "Unknown"
        cpus = row.get("cpus")
        memory = row.get("memory")
        mounts = config.get("mounts")
        cpu_text = str(cpus) if type(cpus) is int and 0 < cpus <= 1024 else "?"
        memory_text = str(memory // 1048576) if type(memory) is int and 0 < memory <= 1024**5 else "?"
        mount_count = "0" if mounts is None else str(len(mounts)) if type(mounts) is list and len(mounts) <= 4096 else "?"
        rows.append((name, f"{name} · {status} · {cpu_text} CPU · {memory_text} MiB · {mount_count} mounts"))
    if not rows:
        return "No Linux Vault VMs found."
    lines = [entry for _, entry in sorted(rows)[:INVENTORY_LIMIT]]
    if len(rows) > INVENTORY_LIMIT:
        lines.append(f"{len(rows) - INVENTORY_LIMIT} additional Linux Vault VMs omitted.")
    return "\n".join(lines)


def desktop_environment(v):
    settings = private(v.root) / "ai-vault-settings.json"
    need(settings.resolve() == settings)
    if os.path.lexists(settings):
        info = safe(settings).stat()
        need(info.st_uid == os.getuid() and not info.st_mode & 0o077 and info.st_size <= 65536)
        policy = read(settings)
        need(type(policy) is dict and policy.get("activity_log", True) is True
             and policy.get("activity_keep_days") is None)
    return {**v.env, "AI_VAULT_SETTINGS": str(settings)}


def checked_desktop_folder(v, result):
    selected = Path(result)
    need(selected.is_absolute() and selected.resolve(strict=True) == selected
         and selected.is_dir() and str(selected).isprintable())
    candidate = tuple(part.casefold() for part in selected.parts)
    for boundary in (v.root, v.vol, v.image, v.lima, v.src):
        boundary = Path(boundary).resolve()
        parts = tuple(part.casefold() for part in boundary.parts)
        common = min(len(parts), len(candidate))
        need(parts[:common] != candidate[:common])
        # APFS aliases can refer to the same directory even with different lexical roots.
        need(not any(selected.samefile(parent) for parent in boundary.parents if parent.exists()))
        if boundary.exists():
            need(not any(boundary.samefile(parent) for parent in selected.parents)
                 and not selected.samefile(boundary))
    return selected


@contextmanager
def scoped_terminal(v, m, actions, target):
    """Carry the plugin settings into the pinned native Terminal launcher."""
    env = desktop_environment(v)
    inherited = ("PATH", "AI_VAULT_SETTINGS", "AI_VAULT_SERVICES", "AI_VAULT_RSYNC")
    exports = [f"export {key}={shlex.quote(env[key])}" for key in inherited if key in env]
    process = m.subprocess
    ask = actions._ask
    opened = False

    class TerminalProcess:
        def __getattr__(self, name):
            return getattr(process, name)

        def run(self, argv, **options):
            nonlocal opened
            if argv and argv[0] == m.OPEN:
                need(not opened and argv[0] == "/usr/bin/open" and len(argv) == 2 and actions._scripts)
                generated = Path(argv[1])
                directory = private(Path(actions._scripts.name).resolve(strict=True))
                need(generated.is_absolute() and generated.parent.resolve(strict=True) == directory)
                script = safe(directory / generated.name)
                need(script.suffix == ".command")
                fd = os.open(script, os.O_RDWR | os.O_NOFOLLOW)
                with os.fdopen(fd, "r+", encoding="utf-8") as file:
                    info = os.fstat(file.fileno())
                    need(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                         and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o700 and info.st_size <= 65536)
                    first = file.readline()
                    need(first == "#!/bin/zsh -i\n")
                    body = file.read()
                    file.seek(0)
                    file.write("#!/bin/zsh -f\n" + "\n".join(exports) + "\n" + body)
                    file.truncate()
                argv = [m.OPEN, str(script)]
                opened = True
            return process.run(argv, **options)

    def validate_dialog(script, *texts):
        result = ask(script, *texts)
        if script == m.ASK_FOLDER:
            checked_desktop_folder(v, result)
        if target == "second" and script == m.ASK_TEXT:
            need(type(result) is str)
            name = result.strip()
            need(not owned_by_roam(v, name) and name not in PROTECTED_BASES)
        return result

    m.subprocess = TerminalProcess()
    actions._ask = validate_dialog
    try:
        yield
        need(opened)
    finally:
        m.subprocess = process
        actions._ask = ask


def launch_sensitive_terminal(m, actions, target):
    command, button, warning = RISKY_TERMINAL[target]
    need(m.TERMINAL.get(target) == (command, True, "vault-base", None))
    ask = actions._ask
    approved_folder = False

    def prompt(script, *texts):
        nonlocal approved_folder
        result = ask(script, *texts)
        if script == m.ASK_FOLDER:
            need(not approved_folder)
            selected = Path(result)
            need(selected.is_absolute() and selected.resolve(strict=True) == selected and selected.is_dir())
            need(str(selected).isprintable())
            info = selected.stat()
            ask(m.CONFIRM, f"Selected project folder\n{selected}\n\n{warning}", button)
            current = selected.lstat()
            need(stat.S_ISDIR(current.st_mode) and (current.st_dev, current.st_ino) == (info.st_dev, info.st_ino)
                 and selected.resolve(strict=True) == selected)
            approved_folder = True
        return result

    actions._ask = prompt
    try:
        actions._run_job(actions._actions["terminal"],target)
        need(approved_folder and actions.view()["state"]=="done")
    finally:
        actions._ask = ask

def linux_inventory(v):
    """Capture identities for the prompt and recheck immediately before the upstream shell runs."""
    inventory = {}
    for name, row in v.machines().items():
        if row.get("config", {}).get("os") != "Linux":
            continue
        need(MACHINE_NAME.fullmatch(name) and row.get("name") == name)
        entry = v.lima / name
        need(entry.resolve(strict=True) == entry)
        meta = entry.stat()
        need(stat.S_ISDIR(meta.st_mode))
        configuration = safe(entry / "lima.yaml")
        need(configuration.stat().st_size <= 1024 * 1024)
        disk = next((entry / filename for filename in ("disk", "diffdisk") if os.path.lexists(entry / filename)), None)
        disk_id = None
        if disk is not None:
            stat_disk = safe(disk).stat()
            disk_id = (stat_disk.st_dev, stat_disk.st_ino)
        inventory[name] = (
            row.get("config", {}).get("os"), row.get("status"),
            meta.st_dev, meta.st_ino, digest(configuration.read_bytes()), disk_id,
        )
    return inventory


def owned_by_roam(v, name):
    return name == getattr(v, "vm", None) or name.startswith(("roam-", "roamopt-", "roamshare-", "roamname-"))


def maintenance_path(v):
    return v.env["PATH"] + ":/usr/local/bin"


def container_identity(v):
    executable = shutil.which("container", path=maintenance_path(v))
    if executable is None:
        return None
    path = Path(executable).resolve(strict=True)
    details = path.stat()
    need(stat.S_ISREG(details.st_mode) and os.access(path, os.X_OK))
    return (path, details.st_dev, details.st_ino, details.st_ctime_ns)


def run_linux_shell(v, *words, failed):
    """Use the same configured Lima path as the inventory check."""
    upgrading = words == ("vault-upgrade",)
    argv = ["/bin/zsh", "-f", "-c", 'source "$1" && shift && "$@"', "ai-vault",
            str(v.src / "shell/ai-sandbox.zsh"), *words]
    if upgrading:
        argv = ["/usr/bin/env", "PATH=" + maintenance_path(v), *argv]
    try:
        v.run(*argv, timeout=3480 if words[0] in ("vault-init-base", "vault-upgrade") else 120)
    except ValueError as error:
        raise RuntimeError(failed) from error


def retag_throwaway(v, container):
    need(container_identity(v) == container)
    binary = container[0]
    # Share the exact local tag with the throwaway profile.
    profiles = Path(__file__).resolve().parents[1] / "profiles"
    sys.path.insert(0, str(profiles))
    try:
        from profile_backend import LOCAL_IMAGE
    finally:
        sys.path.remove(str(profiles))
    v.run(binary, "image", "tag", "ai-ephemeral", LOCAL_IMAGE, timeout=45)
    v.run(binary, "image", "inspect", LOCAL_IMAGE, timeout=45)


def require_stopped(v, name, prior):
    current = linux_inventory(v).get(name)
    need(current is not None and current[:2] == ("Linux", "Stopped")
         and current[2:] == prior[2:])


def stop_linux(v, m, actions):
    # Pin each name and identity. The upstream --all command would re-enumerate the volume.
    inventory = linux_inventory(v)
    if not inventory:
        return
    need(all(identity[:2] in (("Linux", "Running"), ("Linux", "Stopped"))
             for identity in inventory.values()))
    running = {name: identity for name, identity in sorted(inventory.items()) if identity[1] == "Running"}
    if not running:
        return
    actions._ask(m.CONFIRM, "Stop these running Linux Vault VMs? Any running jobs will be interrupted.\n\n"
                 + "\n".join(running), "Stop VMs")
    need(linux_inventory(v) == inventory and "stop" in actions._actions)

    def stop_approved(_):
        shell = actions._shell
        try:
            for name, identity in running.items():
                def checked_shell(*words, failed):
                    need(words == ("vault-stop", name) and linux_inventory(v).get(name) == identity)
                    return shell(*words, failed=failed)

                actions._shell = checked_shell
                actions._actions["stop"](name)
                require_stopped(v, name, identity)
        finally:
            actions._shell = shell
        return "The confirmed Linux Vault VMs are stopped."

    actions._run_job(stop_approved, "")
    need(actions.view()["state"] == "done")


def local_linux(v, m, actions, target):
    need(target in LINUX)
    if target == "stop-all":
        stop_linux(v, m, actions)
        return
    container = None
    if target in ("stop", "repair", "delete"):
        # The target comes only from the interactive Mac dialog, never a Roam selector.
        requested = {
            "stop": ("running VM to stop", "Running", "vault-stop"),
            "repair": ("broken VM to repair", "Broken", "vault-repair"),
            "delete": ("stopped VM to delete", "Stopped", "vault-rm"),
        }
        description, expected, verb = requested[target]
        message = f"Type the exact name of the Linux {description}. Base templates are excluded."
        if target == "delete":
            message += "\n\nPi Roam project VMs are excluded."
        name = actions._ask(m.ASK_TEXT, message, str(v.src / "ui/icon.icns"))
        need(type(name) is str and MACHINE_NAME.fullmatch(name) and name not in PROTECTED_BASES)
        if target == "delete":
            need(not owned_by_roam(v, name))
        inventory = linux_inventory(v)
        identity = inventory.get(name)
        need(identity is not None and identity[:2] == ("Linux", expected) and identity[-1] is not None)
        command = (verb, name)
        if target == "stop":
            actions._ask(m.CONFIRM, f"Stop {name}? Running jobs will be interrupted. The VM's files stay.", "Stop")
        # Repair and delete display the pinned upstream exact-name confirmation.
        job, argument = target, name
        snapshot = lambda: linux_inventory(v).get(name)
        planned = identity
    else:
        inventory = linux_inventory(v)
        if target == "setup":
            # Fresh setup only. Resetting a present base or cleaning up a partial template needs local maintenance.
            need("vault-base" not in inventory and not os.path.lexists(v.lima / "vault-base"))
            warning = "Create the Linux vault-base template? Setup downloads Ubuntu and coding tools and uses disk space."
            job, command = "setup-vm", ("vault-init-base",)
        else:
            base = inventory.get("vault-base")
            need(base is not None and base[:2] == ("Linux", "Stopped") and base[-1] is not None)
            need(all(identity[1] == "Stopped" for identity in inventory.values()))
            container = container_identity(v)
            warning = "Upgrade the stopped Linux vault-base template? This can download packages."
            if container:
                warning += " Apple Container will also rebuild and retag the local ai-ephemeral image."
            job, command = "upgrade", ("vault-upgrade",)
        actions._ask(m.CONFIRM, warning, "Continue")
        argument = ""
        snapshot = lambda: linux_inventory(v)
        planned = inventory

    need(job in actions._actions and snapshot() == planned)
    shell = actions._shell

    def checked_shell(*words, failed):
        # In particular, setup does not inherit the native action's path that replaces an existing base.
        need(words == command and snapshot() == planned)
        if target == "setup":
            need(not os.path.lexists(v.lima / "vault-base"))
        if target == "upgrade":
            need(container_identity(v) == container)
        return shell(*words, failed=failed)

    actions._shell = checked_shell
    try:
        actions._run_job(actions._actions[job], argument)
        need(actions.view()["state"] == "done")
        if target in ("stop", "repair"):
            require_stopped(v, name, identity)
        elif target == "delete":
            need(name not in linux_inventory(v) and not os.path.lexists(v.lima / name))
        elif target == "setup":
            current = linux_inventory(v).get("vault-base")
            need(current is not None and current[:2] == ("Linux", "Stopped") and current[-1] is not None)
        elif target == "upgrade":
            require_stopped(v, "vault-base", base)
            if container is not None:
                retag_throwaway(v, container)
    finally:
        actions._shell = shell


def request(v,m,action,target,label):
    if action=="linux" and target=="list":
        return {"opened":True,"inventory":list_linux(v)}
    actions=m.Actions(str(v.vol),str(v.lima),str(v.image),lambda:list(v.machines().values()))
    actions.job={"state":"running","lines":[]}
    try:
        if action == "linux":
            actions._shell = lambda *words, failed: run_linux_shell(v, *words, failed=failed)
            local_linux(v, m, actions, target)
            return {"opened": True}
        if action=="terminal":
            need(target in m.TERMINAL and target in TERMINAL)
        elif action in ("key-set","key-remove"):
            need(target in m.KEYS and target in KEYS)
        else:need(action=="unlock" and not target)
        def local_consent():
            actions._ask(m.CONFIRM, "Pi Roam requested this AI Vault action on this Mac.\n\n" + label +
                         "\n\nOnly continue if you initiated it. Terminal actions are independent of the Roam workspace "
                         "and may use network services or change local files.", "Continue")
            actions._run_job(actions._actions[action], target)
            need(actions.view()["state"] == "done")

        if action == "terminal":
            with scoped_terminal(v, m, actions, target):
                if target in RISKY_TERMINAL:
                    launch_sensitive_terminal(m, actions, target)
                else:
                    local_consent()
            # Keep the upstream script available until Terminal opens it.
            try:
                actions._ask(m.CONFIRM, "Wait until the AI Vault Terminal window opens, then close this notice.", "Done")
            except m.Cancelled:
                pass
        else:
            local_consent()
        return {"opened":True}
    finally:actions.close()
