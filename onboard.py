"""Check and enroll a dedicated local Linux Vault for an isolated Pi Roam trial."""

import argparse
import getpass
import json
import os
from pathlib import Path
import platform
import plistlib
import re
import shlex
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "backend"))
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE / "profiles"))
from engine import check_argv, checkcfg, digest, private, read, safe, scan
from profile_backend import LOCAL_IMAGE
from provision import from_archive

DEFAULT_RELEASE = Path.home() / "Library/Application Support/Pi/Install/current"
DEFAULT_BUNDLE = Path.home() / ".ai-vault.sparsebundle"
DEFAULT_VOLUME = Path("/Volumes/AIVault")
SYSTEM_PATH = "/usr/bin:/bin:/usr/sbin:/sbin"
SAMPLE_TEST = ["/usr/bin/python3", "-I", "-B", "tests/test_roam.py"]
RELAY_MODELS = ("gpt-6-luna", "gpt-5.3-codex")
CODEX_APP = Path("/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex")


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def local_path(path):
    require(path.is_absolute() and path.resolve() == path and str(path).isprintable(),
            "Use an absolute path without symlinks or control characters")
    return path


def expand_path(text):
    return local_path(Path(text).expanduser())


def tool_path(name, option, default_path=None):
    candidate = option or shutil.which(name, path=default_path)
    require(candidate, f"{name} is missing. Supply an absolute path to the installed executable.")
    path = Path(candidate)
    require(path.is_absolute() and path.name == name and ":" not in str(path)
            and str(path).isprintable() and path.is_file() and os.access(path, os.X_OK),
            f"Use a trusted executable named {name}")
    return path


def tool_output(argv, extra_env=None):
    return subprocess.check_output(argv, timeout=12, env={
        "PATH": SYSTEM_PATH, "HOME": str(Path.home()), "USER": getpass.getuser(),
        "LANG": "C", **(extra_env or {}),
    }, stderr=subprocess.DEVNULL)


def version_at_least(text, pattern, minimum):
    match = re.search(pattern, text)
    require(match and tuple(map(int, match.groups())) >= minimum, f"Expected {'.'.join(map(str, minimum))} or newer")
    return match.group(0)


def upstream_check(path, desktop=False):
    pins = read(HERE / "upstream.json")
    if desktop:
        pins = {**pins, **read(HERE / "desktop.json")}
    for relative, expected in pins.items():
        require(digest(safe(path / relative).read_bytes()) == expected,
                f"AI Vault checkout mismatch at {relative}")
    return f"{len(pins)} pinned files verified"


def release_check(path):
    path = path.resolve(strict=True)
    expected = read(HERE / "package.json")["peerDependencies"]["@earendil-works/pi-roam"]
    release = path / "node_modules/@earendil-works/pi-roam"
    require(read(release / "package.json")["version"] == expected, f"Expected Pi Roam {expected}")
    tool_path("node", path / "node/bin/node")
    safe(release / "dist/pi-roam.js")
    return expected


def template_check(lima, bundle, volume):
    require(volume.parent == Path("/Volumes") and re.fullmatch(r"[A-Za-z0-9_-]+", volume.name),
            "Use a named directory under /Volumes")
    require(bundle.is_dir(), "Create the dedicated encrypted sparsebundle in the local AI Vault app")
    require(volume.is_mount(), "Unlock the dedicated encrypted volume in the local AI Vault app")
    images = plistlib.loads(tool_output(["/usr/bin/hdiutil", "info", "-plist"]))["images"]
    matches = [image for image in images
               if any(entry.get("mount-point") == str(volume) for entry in image["system-entities"])]
    require(len(matches) == 1 and matches[0]["image-path"] == str(bundle)
            and matches[0]["image-encrypted"], "Mounted volume does not match the requested encrypted image")
    bootstrap = volume / ".roam-bootstrap"
    if os.path.lexists(bootstrap):
        require(bootstrap.resolve() == bootstrap and safe(bootstrap / "status").read_bytes() == b"ready\n",
                "Linux template setup is incomplete. Check the local template setup log.")
    base = volume / "lima/vault-base"
    safe(base / "lima.yaml")
    safe(base / "disk")
    require(not any(base.glob(".copy-*")), "Prepare a clean base without inherited copy state")
    output = tool_output([lima, "list", "--json", "vault-base"], {"LIMA_HOME": str(base.parent)})
    require(output.strip(), "Prepare the vault-base Ubuntu ARM64 template in the local AI Vault app")
    try:
        checkcfg(json.loads(output), "vault-base", template=True)
    except (KeyError, TypeError, ValueError) as error:
        raise ValueError("vault-base must be a stopped ARM64 Linux VM without host mounts, host loopback, extra disks or custom networks") from error
    return "Stopped Linux ARM64 base on the requested encrypted image"


def container_check(path):
    executable = shutil.which("container", path=path + ":/usr/local/bin")
    require(executable, "Apple Container is missing from the Vault helper's tool paths")
    container = tool_path("container", executable)
    tool_output([container, "system", "status"])
    try:
        image = json.loads(tool_output([container, "image", "inspect", LOCAL_IMAGE]))
    except (ValueError, subprocess.CalledProcessError) as error:
        raise ValueError(f"Prepare AI Vault's image and tag it locally as {LOCAL_IMAGE}") from error
    require(isinstance(image, list) and len(image) == 1, f"Cache the exact local image {LOCAL_IMAGE}")
    return f"Running service with cached image {LOCAL_IMAGE}"


def relay_check(path):
    tool_path("node", path.resolve() / "node/bin/node")
    tool_path("codex", CODEX_APP)
    safe(HERE / "runner/live/codex-relay.mjs")
    return "Bundled Codex and relay found. The relay checks the Mac's ChatGPT login at startup."


def helper(script, *args):
    return [sys.executable, "-I", "-B", HERE / script, *args]


def printable(argv):
    return shlex.join([str(word) for word in argv])


def display(argv):
    print("  " + printable(argv))


def run_local(argv):
    subprocess.run(argv, check=True, timeout=120)


def parts_overlap(first, second):
    return first.is_relative_to(second) or second.is_relative_to(first)


def choose_guest_test(args):
    if args.sample:
        require(not args.test or args.test == SAMPLE_TEST, "Use the supplied sample test command")
        args.test = SAMPLE_TEST
    require(args.test, "Pass the guest command after --test")
    return check_argv(args.test)


def helper_path(lima, rsync):
    # Follow configure.py's PATH so readiness reflects what the broker will run.
    return ":".join((str(lima.parent), str(rsync.parent), str(Path(sys.executable).parent), SYSTEM_PATH))


def check_config(args, lima, rsync):
    if not os.path.lexists(args.config):
        return None
    path = safe(private(args.config) / "vault.json")
    require(path.stat().st_mode & 0o077 == 0 and path.stat().st_uid == os.getuid(),
            "Use a configuration owned by the local Mac account")
    cfg = read(path)
    expected = {
        "base": "vault-base", "upstream": str(args.upstream), "volume": str(args.volume),
        "bundle": str(args.bundle), "rsync": str(rsync), "path": helper_path(lima, rsync),
        "home": str(Path.home()), "user": getpass.getuser(), "pins": read(HERE / "upstream.json"),
        "allowDetach": args.allow_detach,
    }
    require(all(cfg.get(key) == value for key, value in expected.items())
            and cfg.get("desktop") == (read(HERE / "desktop.json") if args.desktop_controls else None),
            "Existing configuration differs. Choose a separate configuration or use its original settings.")
    for directory in ("backend", "profiles"):
        for source in (HERE / directory).iterdir():
            if source.suffix not in (".py", ".sh", ".zsh"):
                continue
            installed = args.config / directory / source.name
            require(installed.is_file() and digest(safe(installed).read_bytes()) == digest(source.read_bytes()),
                    "The installed helper differs from this plugin. Use a separate configuration for this release.")
    return cfg


def check_source(args):
    require(args.project is not None and args.config is not None, "Provide --project and --config")
    require(re.fullmatch(r"[a-z][a-z0-9-]{0,30}", args.alias), "Use 1–31 lowercase letters, numbers or hyphens for the alias")
    require(not any(parts_overlap(args.project, path) for path in (
        args.config, args.upstream, args.volume, args.bundle, HERE,
    )), "The project overlaps a Vault or plugin location")
    require(not args.config.is_relative_to(HERE), "Keep the configuration outside the plugin source")
    require(len(args.project.parts) > 3
            and all(not part.startswith(".") for part in args.project.parts),
            "Choose a bounded project directory with visible path components")
    require(not args.sample or args.project.parent.is_dir(), "Create the sample project's parent directory first")
    if not args.project.exists():
        require(args.sample, "Choose an existing project or use --sample to create one")
        if args.chatgpt_relay:
            public = read(HERE / "test/guest-observed.json")["source"]
            require(all(digest(safe(args.upstream / name).read_bytes()) == expected
                        for name, expected in public.items() if name != "tests/test_roam.py"),
                    "The upstream inputs differ from the public MIT sample")
        return
    require(args.project.is_dir(),
            "Choose a populated project with files matching the Vault copy rules")
    files = scan(args.project, True)
    require(files, "Choose a populated project with files matching the Vault copy rules")
    if args.sample:
        require((args.project / "tests/test_roam.py").is_file(), "Choose an unused sample project path")
        names = {"LICENSE", "README.md", "bin/ai_vault_activity.py", "tests/test_roam.py", "tests/verify-activity.py"}
        require(set(files) == names
                and all((args.project / name).read_bytes() == (args.upstream / name).read_bytes()
                        for name in names - {"tests/test_roam.py"}), "Sample path already contains a different project")
    if args.chatgpt_relay and not getattr(args,"public_project",False):
        public = read(HERE / "test/guest-observed.json")["source"]
        require(set(files) == set(public)
                and all(digest(safe(args.project / name).read_bytes()) == expected for name, expected in public.items()),
                "Use a pristine public MIT sample for the ChatGPT relay")


def enroll(args, lima, rsync, confirm=input, execute=run_local):
    test_command = choose_guest_test(args)
    check_source(args)
    cfg = check_config(args, lima, rsync)
    agent = "provider" if args.chatgpt_relay else ("offline" if args.sample else "off")
    previous = cfg["projects"].get(args.alias) if cfg else None
    matches = {"source": str(args.project), "test": test_command, "agent": agent,
               "command": "offline", "providers": False}
    if previous is not None:
        require(all(previous.get(key) == value for key, value in matches.items())
                and previous.get("chatgptRelay", False) is args.chatgpt_relay
                and previous.get("model") == args.model, "Alias is enrolled with different settings")
        print("The alias is already enrolled with these settings.")
        return True

    print(f"Configuration  {args.config}")
    print(f"Project  {args.project}")
    print(f"Alias  {args.alias}")
    print(f"Guest test  {printable(test_command)}")
    print(f"Encrypted volume  {args.volume}")
    if args.chatgpt_relay:
        print("Confirm every project file is public and safe to share before enrollment.")
        print(f"Model  {args.model} via the host Mac's ChatGPT login")
        print("Prompts and guest tool results will go to OpenAI when you approve a task.")
    phrase = f"ENROLL {args.alias}"
    if confirm(f"Type {phrase} to enroll this project: ") != phrase:
        print("Enrollment canceled.")
        return False
    if args.sample and not args.project.exists():
        execute(helper("test/real_project.py", args.upstream, args.project))
        if args.chatgpt_relay:
            check_source(args)
    if cfg is None:
        flags = [flag for enabled, flag in (
            (args.desktop_controls, "--desktop-controls"), (args.allow_detach, "--allow-detach")
        ) if enabled]
        execute(helper("configure.py", "--config", args.config, "init", "--upstream", args.upstream,
                       "--volume", args.volume, "--bundle", args.bundle,
                       "--lima", lima, "--rsync", rsync, *flags))
    relay = ["--chatgpt-relay", "--provider", "openai", "--model", args.model] if args.chatgpt_relay else []
    execute(helper("configure.py", "--config", args.config, "add", args.alias, args.project,
                   "--agent", agent, "--command", "offline", *relay, *(["--public-project"] if getattr(args,"public_project",False) else []), "--test", *test_command))
    return True


def launch_instructions(args):
    print("Start the isolated Roam harness with this command.")
    display(helper("run.py", "ui", "--config", args.config, "--project", args.alias,
                   "--release", args.release, "--installed-helper"))
    print("Open the printed owner Sign-in and Settings links. Under Machines, open the alias and approve Create and copy.")
    if (args.sample or args.chatgpt_relay) and args.node_archive and args.pi_package:
        print("After the machine shows Running, provision the guest from a separate terminal.")
        display(helper("provision.py", "--config", args.config, "--alias", args.alias,
                       "--node-archive", args.node_archive, "--package", args.pi_package))
    if args.chatgpt_relay:
        print("Start the relay in a separate Terminal on the Mac before approving a public project task.")
        display([args.release.resolve() / "node/bin/node", HERE / "runner/live/codex-relay.mjs",
                 "--registry", args.config / "relay.json", "--model", args.model])
        print('Wait for the line with "ready":true. Return to Machines to approve a public project coding prompt.')
        print("Press Control-C in the relay Terminal when the trial is finished.")
    print("When finished, revoke the session grant, stop the VM in Machines, and enter quit in the harness terminal.")
    if args.pi_dir:
        print("Optional manual install after you start your separately scoped disposable Pi with PI_ROAM_VAULT_HOME set to this configuration.")
        display(["pi-roam", "--dir", args.pi_dir, "plugin", "install", HERE])


def parse(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["check", "enroll"])
    parser.add_argument("--upstream", required=True, type=expand_path)
    parser.add_argument("--release", type=lambda value: Path(value).expanduser().resolve(), default=DEFAULT_RELEASE)
    parser.add_argument("--lima")
    parser.add_argument("--rsync")
    parser.add_argument("--bundle", type=expand_path, default=DEFAULT_BUNDLE)
    parser.add_argument("--volume", type=expand_path, default=DEFAULT_VOLUME)
    parser.add_argument("--node-archive", type=expand_path)
    parser.add_argument("--pi-package", type=expand_path)
    parser.add_argument("--config", type=expand_path)
    parser.add_argument("--project", type=expand_path)
    parser.add_argument("--alias", default="demo")
    parser.add_argument("--sample", action="store_true")
    parser.add_argument("--public-project",action="store_true",help="Confirm this whole project is public and can be shared with OpenAI")
    parser.add_argument("--chatgpt-relay", action="store_true", help="Use the Mac's ChatGPT login for a reviewed public project")
    parser.add_argument("--model", choices=RELAY_MODELS)
    parser.add_argument("--desktop-controls", action="store_true")
    parser.add_argument("--allow-detach", action="store_true")
    parser.add_argument("--pi-dir", type=expand_path, help="Separate disposable Pi for an optional printed install command")
    parser.add_argument("--test", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    if args.public_project and (args.sample or not args.chatgpt_relay):
        parser.error("Use --public-project with --chatgpt-relay on a separate existing project")
    if args.chatgpt_relay and not ((args.sample or args.public_project) and args.model):
        parser.error("--chatgpt-relay requires --sample or --public-project and --model")
    if args.model and not args.chatgpt_relay:
        parser.error("--model requires --chatgpt-relay")
    return args


def mac_check():
    require(platform.system() == "Darwin" and platform.machine() == "arm64",
            "Use an Apple Silicon Mac with a native Python interpreter")
    release = tool_output(["/usr/bin/sw_vers", "-productVersion"]).decode().strip()
    require(int(release.split(".")[0]) >= 26, "Use macOS 26 or newer")
    require(sys.version_info >= (3, 9), "Use Python 3.9 or newer")
    return f"macOS {release} on Apple Silicon"


def run(argv=None):
    args = parse(argv)
    failed = []

    def report(label, check, required=True):
        try:
            result = check()
        except (OSError, TypeError, ValueError, KeyError, subprocess.SubprocessError) as error:
            detail = str(error).strip()
            print(f"{'Required' if required else 'Optional'}  {label} · {detail or 'readiness check failed'}")
            if required:
                failed.append(label)
            return None
        print(f"Ready  {label} · {result}")
        return result

    report("Mac", mac_check)
    report("Roam release", lambda: release_check(args.release))
    report("AI Vault files", lambda: upstream_check(args.upstream, args.desktop_controls))
    lima = rsync = None
    def lima_check():
        nonlocal lima
        path = tool_path("limactl", args.lima)
        version = version_at_least(tool_output([path, "--version"]).decode(), r"\bversion (\d+)\.(\d+)\.(\d+)", (2, 3, 0))
        lima = path
        return version

    def rsync_check():
        nonlocal rsync
        path = tool_path("rsync", args.rsync)
        version = version_at_least(tool_output([path, "--version"]).decode(), r"\brsync\s+version (\d+)\.(\d+)\.(\d+)", (3, 5, 2))
        rsync = path
        return version

    report("Lima", lima_check)
    report("rsync", rsync_check)
    path = helper_path(lima, rsync) if lima and rsync else SYSTEM_PATH
    report("jq and zsh", lambda: (
        tool_path("zsh", "/bin/zsh"),
        tool_output([tool_path("jq", None, path), "--version"]).decode().strip(),
    )[1])
    report("Apple Container", lambda: container_check(path), required=False)
    if args.chatgpt_relay:
        report("ChatGPT relay", lambda: relay_check(args.release))
    if args.node_archive and args.pi_package:
        def payload_check():
            count = from_archive(args.node_archive, args.pi_package)
            return f"{count} files verified for Linux ARM64"
        report("Guest Pi", payload_check)
    elif args.sample or args.node_archive or args.pi_package:
        report("Guest Pi", lambda: require(False, "Provide --node-archive and --pi-package"))
    else:
        print("Optional  Guest Pi · provide --node-archive and --pi-package to verify the local payload")
    if lima:
        locked_or_unready = report("Linux template", lambda: template_check(lima, args.bundle, args.volume)) is None
        if locked_or_unready:
            if args.volume.is_mount() and not os.path.lexists(args.volume / "lima/vault-base"):
                print("Check the new Linux template setup locally. A separate confirmation is required before any download.")
                display(helper("backend/bootstrap.py", "--upstream", args.upstream, "--lima", lima, "--volume", args.volume, "--bundle", args.bundle, "--check"))
            elif args.volume == DEFAULT_VOLUME and args.bundle == DEFAULT_BUNDLE:
                print("Open the pinned AI Vault controls locally and prepare the dedicated Linux base.")
                display(helper("configure.py", "setup", "--upstream", args.upstream))
            else:
                print("Prepare this dedicated image and its Linux base through AI Vault on the Mac.")
    if failed:
        return 1
    if args.action == "check":
        return 0
    require(sys.stdin.isatty() and sys.stdout.isatty(), "Run enrollment in a local interactive terminal")
    require(args.config and args.project, "Provide --project and --config")
    if args.pi_dir:
        require(args.pi_dir != Path.home() and args.pi_dir != Path("/")
                and all(not parts_overlap(args.pi_dir, path) for path in (args.config, args.project, HERE)),
                "Use a separate disposable Pi directory")
    if not enroll(args, lima, rsync):
        return 1
    launch_instructions(args)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(run())
    except (OSError, ValueError, KeyError, TypeError, EOFError, subprocess.SubprocessError) as exc:
        sys.exit(f"Setup stopped. {exc}")
