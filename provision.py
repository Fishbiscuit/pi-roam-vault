"""Install a locally prepared Pi coding agent into one enrolled, running Vault VM."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys

ROOT = Path(__file__).resolve().parent if "__file__" in globals() else None
PI_VERSION = "1.10.0"
PI_NAME = "@earendil-works/pi-coding-agent"
PACKAGE_ENTRY = "pi-package/dist/bundle/cli.js"
REQUIRED = {
    "node", "offline.mjs", "pi-package/package.json", PACKAGE_ENTRY,
    "pi-package/dist/bundle/index.js", "pi-package/dist/bundle/rpc-entry.js",
}
MAX_NODE = 128 * 1024 * 1024
MAX_FILE = 8 * 1024 * 1024
MAX_TOTAL = 160 * 1024 * 1024
MAX_HEADER = 96 * 1024
MAX_FILES = 512
HASH = re.compile(r"[0-9a-f]{64}")
BOOT_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
PACKAGE_FILE = re.compile(r"pi-package/(?:README\.md|LICENSE(?:\.md)?|package\.json|dist/bundle/(?:chunks/)?[A-Za-z0-9_.-]+\.js)")
RUNNER = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,48}\.mjs")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def payload_path(path):
    return isinstance(path, str) and len(path) <= 200 and (
        path == "node" or PACKAGE_FILE.fullmatch(path) or RUNNER.fullmatch(path)
    )


def check_header(header):
    require(isinstance(header, dict) and set(header) == {"version", "boot", "files"}
            and header["version"] == 1 and isinstance(header["boot"], str)
            and BOOT_ID.fullmatch(header["boot"]), "Invalid install header")
    files = header["files"]
    require(isinstance(files, dict) and REQUIRED <= set(files) and len(files) <= MAX_FILES,
            "Incomplete Pi bundle")
    total = 0
    for path, entry in files.items():
        require(payload_path(path), "Invalid install path")
        require(isinstance(entry, list) and len(entry) == 2 and type(entry[0]) is int
                and isinstance(entry[1], str) and HASH.fullmatch(entry[1]), "Invalid install manifest")
        require(0 < entry[0] <= (MAX_NODE if path == "node" else MAX_FILE), "Install file exceeds its size limit")
        total += entry[0]
    require(total <= MAX_TOTAL, "Install exceeds its total size limit")
    return files


def node_elf(data):
    require(len(data) >= 64 and data[:7] == b"\x7fELF\x02\x01\x01",
            "Use an uncompressed 64-bit little-endian Linux ARM64 Node binary")
    file_type, machine, version = struct.unpack_from("<HHI", data, 16)
    require(file_type in (2, 3) and machine == 183 and version == 1,
            "Use an executable Linux ARM64 Node binary")


def pi_metadata(data):
    info = json.loads(data)
    require(isinstance(info, dict) and info.get("name") == PI_NAME
            and info.get("version") == PI_VERSION, f"Use the Pi coding agent {PI_VERSION} bundle")


def canonical(path):
    require(path.is_absolute() and path.resolve() == path, "Use an absolute, symlink-free path")
    return path


def stable_stat(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


def read_local(path, limit):
    canonical(path)
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and 0 < before.st_size <= limit,
            "Install input must be a bounded regular file")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        require(stable_stat(before) == stable_stat(os.fstat(stream.fileno())), "Install input changed while opening")
        data = stream.read(limit + 1)
        require(len(data) == before.st_size
                and stable_stat(before) == stable_stat(os.fstat(stream.fileno())) == stable_stat(os.lstat(path)),
                "Install input changed while reading")
    return data


def package_files(package, budget):
    canonical(package)
    require(package.is_dir(), "Choose a prepared Pi package directory")
    bundle = canonical(package / "dist" / "bundle")
    chunks = canonical(bundle / "chunks")
    paths = [package / "package.json"]
    for optional in ("LICENSE", "LICENSE.md", "README.md"):
        if os.path.lexists(package / optional):
            paths.append(package / optional)
    for directory in (bundle, chunks):
        for path in sorted(directory.iterdir()):
            if path == chunks:
                continue
            relative = "pi-package/" + path.relative_to(package).as_posix()
            require(payload_path(relative), "Unexpected file in prepared Pi bundle")
            paths.append(path)
            require(len(paths) <= MAX_FILES, "Pi bundle contains too many files")
    files = {}
    for path in paths:
        data = read_local(path, min(MAX_FILE, budget))
        budget -= len(data)
        files["pi-package/" + path.relative_to(package).as_posix()] = data
    return files, budget


def encode_payload(node, sha256, package, runner, boot):
    require(isinstance(sha256, str) and HASH.fullmatch(sha256), "Supply a trusted SHA-256 for the uncompressed Node binary")
    runtime = read_local(node, MAX_NODE)
    node_elf(runtime)
    require(hashlib.sha256(runtime).hexdigest() == sha256, "Node SHA-256 does not match")
    files, budget = package_files(package, MAX_TOTAL - len(runtime))
    pi_metadata(files["pi-package/package.json"])
    files["node"] = runtime
    canonical(runner)
    for path in sorted(runner.iterdir()):
        if RUNNER.fullmatch(path.name):
            require(len(files) < MAX_FILES, "Install contains too many files")
            data = read_local(path, min(MAX_FILE, budget))
            budget -= len(data)
            files[path.name] = data
    header = {"version": 1, "boot": boot, "files": {
        path: [len(data), hashlib.sha256(data).hexdigest()] for path, data in sorted(files.items())
    }}
    check_header(header)
    header_bytes = json.dumps(header, separators=(",", ":"), sort_keys=True).encode() + b"\n"
    require(len(header_bytes) <= MAX_HEADER, "Install manifest is too long")
    return b"".join([header_bytes] + [files[path] for path in sorted(files)]), header


def file_digest(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def unpack_payload(stream, directory, boot):
    raw = stream.readline(MAX_HEADER + 1)
    require(len(raw) <= MAX_HEADER and raw.endswith(b"\n"), "Install manifest is missing or too long")
    header = json.loads(raw)
    files = check_header(header)
    require(header["boot"] == boot, "Install guest restarted")
    for name, (remaining, expected) in sorted(files.items()):
        output = directory / name
        output.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        with output.open("xb") as destination:
            while remaining:
                chunk = stream.read(min(remaining, 1024 * 1024))
                require(chunk, "Install transfer ended early")
                destination.write(chunk)
                remaining -= len(chunk)
        require(file_digest(output) == expected, "Install checksum mismatch in guest")
        output.chmod(0o555 if name == "node" else 0o444)
    require(stream.read(1) == b"", "Unexpected data after install payload")
    with (directory / "node").open("rb") as runtime:
        node_elf(runtime.read(64))
    pi_metadata((directory / "pi-package/package.json").read_bytes())
    (directory / "manifest.json").write_bytes(raw)
    (directory / "manifest.json").chmod(0o444)
    return header


def smoke_test(directory, uid, gid):
    import subprocess
    import tempfile

    with tempfile.TemporaryDirectory(prefix="roam-pi-version-", dir="/tmp") as home:
        os.chown(home, uid, gid)
        env = {"HOME": home, "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "XDG_CONFIG_HOME": home,
               "XDG_CACHE_HOME": home, "PI_CODING_AGENT_DIR": home}
        argv = ["/usr/bin/unshare", "--net", "--", "/usr/bin/setpriv",
                "--reuid", str(uid), "--regid", str(gid), "--clear-groups", "--no-new-privs",
                str(directory / "node")]

        def version(args):
            return subprocess.run([*argv, *args, "--version"], env=env, cwd=home, capture_output=True,
                                  text=True, timeout=15, check=True).stdout.strip()

        node_version = version([])
        found = re.fullmatch(r"v(\d+)\.(\d+)\.(\d+)", node_version)
        require(found and tuple(map(int, found.groups())) >= (22, 19, 0), "Pi requires Node 22.19.0 or later")
        require(version([str(directory / PACKAGE_ENTRY)]) == PI_VERSION, "Pi guest version check failed")
        return node_version


def install_guest():
    import platform
    import tempfile

    require(os.getuid() == os.geteuid() == 0 and sys.platform == "linux" and platform.machine() == "aarch64",
            "Expected root via Lima sudo on a Linux ARM64 guest")
    uid = int(os.environ["SUDO_UID"])
    gid = int(os.environ["SUDO_GID"])
    require(uid > 0 and gid > 0, "Install version check requires an ordinary guest user")
    require(not any(fs in Path("/proc/mounts").read_text() for fs in (" virtiofs ", " 9p ", " fuse.sshfs ")),
            "Unexpected shared filesystem in install guest")
    boot_path = Path("/proc/sys/kernel/random/boot_id")
    boot = boot_path.read_text().strip()
    require(BOOT_ID.fullmatch(boot) and len(sys.argv) == 2 and boot == sys.argv[1], "Install guest identity changed")

    opt = Path("/opt")
    info = opt.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
            "Unsafe /opt directory")
    final = opt / "roam-pi"
    require(not os.path.lexists(final), "Pi install target already exists")
    os.umask(0o022)
    with tempfile.TemporaryDirectory(prefix=".roam-pi-install-", dir=opt) as temporary:
        stage = Path(temporary)
        header = unpack_payload(sys.stdin.buffer, stage, boot)
        stage.chmod(0o755)
        node_version = smoke_test(stage, uid, gid)
        require(boot_path.read_text().strip() == boot and not os.path.lexists(final),
                "Install guest or target changed before publication")
        stage.rename(final)
        require(all(file_digest(final / path) == digest for path, (_, digest) in header["files"].items()),
                "Published Pi payload checksum mismatch")
    print("ROAM_PI_INSTALLED " + json.dumps({"boot": boot, "pi": PI_VERSION, "node": node_version,
          "manifest": file_digest(final / "manifest.json")}), flush=True)


# The same bounded unpacking rules run in the guest. No caller-supplied code is used as the installer.
def guest_source():
    source = Path(__file__).read_text()
    return source[:source.index("\n# The same bounded unpacking rules")] + "\ninstall_guest()\n"


TESTED_ARCHIVE = "2c80687029b236cb3db838be270e061391b6cee0bf32ac9aa303a3f15c405152"
TESTED_RUNTIME = "1c6d564647e74cc38562d7d7b163a7bd81261a67a2adbe2b535129f0b560a7a4"

def archive_runtime(archive):
    # Verify before opening any archive member. Never extract its tree or run install scripts.
    import io, tarfile
    data = read_local(archive, 40*1024*1024)
    require(hashlib.sha256(data).hexdigest() == TESTED_ARCHIVE, "Expected the tested Linux ARM64 Node 22.24.0 tar.xz")
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:xz") as src:
        member = src.getmember("node-v22.24.0-linux-arm64/bin/node")
        require(member.isreg() and 0 < member.size <= MAX_NODE, "Invalid runtime archive")
        with src.extractfile(member) as handle:
            binary = handle.read(MAX_NODE + 1)
    require(hashlib.sha256(binary).hexdigest() == TESTED_RUNTIME, "Extracted runtime differs")
    node_elf(binary)
    return binary

def from_archive(archive, package, config=None, alias=None):
    import tempfile
    with tempfile.TemporaryDirectory(prefix="roam-pi-runtime-") as folder:
        exe = Path(folder).resolve() / "node"
        with exe.open("xb") as stream:
            stream.write(archive_runtime(archive))
        if config is None:
            _, header = encode_payload(exe, TESTED_RUNTIME, package, ROOT / "runner", "00000000-0000-0000-0000-000000000000")
            return len(header["files"])
        return provision(config, alias, exe, TESTED_RUNTIME, package)

def provision(config, alias, node, sha256, package):
    sys.path.insert(0, str(ROOT / "backend"))
    from engine import Engine, folder, private

    config = canonical(config)
    with folder(private(config), lock=True):
        engine = Engine(config, alias)
        require(engine.project.get("agent") in ("offline", "provider"),
                "Enroll the selected project for the guest coding agent first")
        require(engine.status()["state"] == "Running", "Start the selected Vault project first")
        engine.state()
        boot = engine.witness()
        payload, header = encode_payload(node, sha256, package, ROOT / "runner", boot)
        require(engine.status()["state"] == "Running" and engine.witness() == boot, "Install guest identity changed")
        try:
            reply = engine.run("limactl", "shell", "--workdir", "/", engine.vm, "/usr/bin/sudo", "-n", "--",
                               "/usr/bin/python3", "-I", "-B", "-c", guest_source(), boot,
                               stdin=payload, timeout=150)
        except ValueError as error:
            raise ValueError("Guest install refused. Check the guest Node artifact, available space, "
                             "existing /opt/roam-pi target, and non-interactive guest sudo.") from error
        marker = "ROAM_PI_INSTALLED "
        receipts = [line[len(marker):] for line in reply.splitlines() if line.startswith(marker)]
        require(len(receipts) == 1, "Guest install did not acknowledge the payload")
        receipt = json.loads(receipts[0])
        summary_hash = hashlib.sha256(json.dumps(header, separators=(",", ":"), sort_keys=True).encode() + b"\n").hexdigest()
        require(receipt["boot"] == boot == engine.witness() and receipt["pi"] == PI_VERSION
                and receipt["manifest"] == summary_hash, "Guest install receipt does not match the validated payload")
        return receipt


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path)
    parser.add_argument("--alias")
    parser.add_argument("--node-archive", type=Path, help="Pinned official Linux ARM64 Node 22.24.0 tar.xz")
    parser.add_argument("--check-inputs", action="store_true", help="Check the archive and Pi payload offline without contacting the VM")
    parser.add_argument("--node", type=Path, help="Uncompressed trusted Linux ARM64 Node executable")
    parser.add_argument("--sha256", help="Verified SHA-256 of the uncompressed Node executable")
    parser.add_argument("--package", required=True, type=Path, help="Prepared Pi 1.10.0 package directory")
    args = parser.parse_args()
    try:
        require(args.check_inputs or (args.config and args.alias), "Supply --config and --alias for a running project")
        if args.node_archive:
            require(not args.node and not args.sha256, "Use one runtime source")
            if args.check_inputs:
                count = from_archive(args.node_archive, args.package)
                print(f"Verified {count} local payload files. No VM contacted.")
                sys.exit(0)
            receipt = from_archive(args.node_archive, args.package, args.config, args.alias)
        else:
            require(not args.check_inputs and args.node and args.sha256, "Supply --node-archive or --node and --sha256")
            receipt = provision(args.config, args.alias, args.node, args.sha256, args.package)
    except (KeyError, OSError, ValueError) as error:
        sys.exit(f"Pi installation failed. {error}")
    print(f"Installed Pi {receipt['pi']} with Node {receipt['node']} in the selected Vault VM.")
