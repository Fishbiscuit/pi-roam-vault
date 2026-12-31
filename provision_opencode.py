"""Install the pinned local OpenCode executable into the running disposable netgraph pilot."""

from contextlib import contextmanager, ExitStack
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parent if "__file__" in globals() else None
VERSION = "2.7.0"
SIZE = 268225528
SHA256 = "e29b27b0ac43d013952c163ad1162c5fed9cf1f5155ecb4dfa66bc3d4321458e"
BOOT = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
TARGET = "opencode"
MARKER = "ROAM_OPENCODE_INSTALLED "
CHUNK = 1024 * 1024


def require(ok, message):
    if not ok:
        raise ValueError(message)


def identity(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mode, info.st_nlink,
            info.st_mtime_ns, info.st_ctime_ns)


def elf(header):
    require(len(header) >= 64 and header[:7] == b"\x7fELF\x02\x01\x01",
            "Use the pinned Linux ARM64 ELF")
    require(struct.unpack_from("<HHI", header, 16) == (2, 183, 1),
            "Use the pinned Linux ARM64 executable")


def checksum(stream):
    value = hashlib.sha256()
    for block in iter(lambda: stream.read(CHUNK), b""):
        value.update(block)
    return value.hexdigest()


@contextmanager
def verified_binary(path):
    require(path.is_absolute() and path.resolve() == path, "Use an absolute binary path without links")
    initial = path.lstat()
    require(stat.S_ISREG(initial.st_mode) and initial.st_nlink == 1 and initial.st_size == SIZE,
            "Expected the pinned, single-link OpenCode binary")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        require(identity(initial) == identity(os.fstat(stream.fileno())), "Binary changed while opening")
        elf(stream.read(64))
        stream.seek(0)
        require(checksum(stream) == SHA256, "OpenCode artifact digest mismatch")
        require(identity(initial) == identity(os.fstat(stream.fileno())) == identity(path.lstat()),
                "Binary changed while verifying")
        stream.seek(0)
        yield stream
        require(identity(initial) == identity(os.fstat(stream.fileno())) == identity(path.lstat()),
                "Binary changed during installation")


@contextmanager
def directory(part, parent=None):
    fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    try:
        meta = os.fstat(fd)
        require(stat.S_ISDIR(meta.st_mode) and meta.st_uid == 0 and meta.st_gid == 0
                and not meta.st_mode & 0o022, "Unsafe guest install directory")
        yield fd
    finally:
        os.close(fd)


def unavailable(fd, name):
    try:
        os.stat(name, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return True
    return False


def store(fd, stream, still_expected):
    require(unavailable(fd, TARGET), "An OpenCode destination already exists")
    size = SIZE
    temporary = ".roam-opencode-" + secrets.token_hex(12)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    handle = os.open(temporary, flags, 0o600, dir_fd=fd)
    try:
        with os.fdopen(handle, "wb") as stage:
            header = stream.read(64)
            elf(header)
            digest = hashlib.sha256(header)
            stage.write(header)
            remaining = size - len(header)
            while remaining:
                block = stream.read(min(remaining, CHUNK))
                require(block, "OpenCode transfer ended early")
                stage.write(block)
                digest.update(block)
                remaining -= len(block)
            require(not stream.read(1) and digest.hexdigest() == SHA256,
                    "Pinned OpenCode transfer digest mismatch")
            stage.flush()
            os.fchmod(stage.fileno(), 0o555)
            os.fsync(stage.fileno())
        require(still_expected(), "Install guest or directory changed during transfer")
        # link() cannot overwrite a path, even if it appears after the existence check.
        os.link(temporary, TARGET, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
    finally:
        os.unlink(temporary, dir_fd=fd)
    final = os.open(TARGET, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    with os.fdopen(final, "rb") as installed:
        info = os.fstat(installed.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and info.st_gid == os.getegid()
                and info.st_nlink == 1 and info.st_size == size and stat.S_IMODE(info.st_mode) == 0o555
                and checksum(installed) == SHA256, "Published OpenCode failed verification")
    os.fsync(fd)


def guest_install():
    import platform

    require(sys.platform == "linux" and platform.machine() == "aarch64" and
            os.getuid() == os.geteuid() == os.getegid() == 0,
            "Expected root via sudo in the Linux ARM64 pilot")
    require(int(os.environ.get("SUDO_UID", "0")) > 0, "Expected sudo from a guest user")
    boot_file = Path("/proc/sys/kernel/random/boot_id")
    require(len(sys.argv) == 2 and BOOT.fullmatch(sys.argv[1]), "Missing install guest identity")
    boot = sys.argv[1]
    require(boot_file.read_text().strip() == boot, "Install guest restarted")
    require(not any(kind in Path("/proc/mounts").read_text() for kind in (" virtiofs ", " 9p ", " fuse.sshfs ")),
            "Unexpected host share in the install guest")
    with ExitStack() as stack:
        fd = stack.enter_context(directory("/"))
        for part in ("usr", "local", "bin"):
            fd = stack.enter_context(directory(part, fd))
        fixed = os.fstat(fd)
        available = os.fstatvfs(fd)
        require(available.f_bavail * available.f_frsize >= SIZE + 64 * 1024 * 1024,
                "Insufficient space for OpenCode in the pilot")
        def still_expected():
            now = os.stat("/usr/local/bin", follow_symlinks=False)
            return (now.st_dev, now.st_ino) == (fixed.st_dev, fixed.st_ino) and boot_file.read_text().strip() == boot
        store(fd, sys.stdin.buffer, still_expected)
    print(MARKER + json.dumps({"version": VERSION, "size": SIZE, "sha256": SHA256, "boot": boot}), flush=True)


# Everything below this marker stays on the Mac.
def guest_source():
    return Path(__file__).read_text().split("\n# Everything below this marker", 1)[0] + "\nguest_install()\n"


def provision(config, alias, binary):
    sys.path.insert(0, str(ROOT / "backend"))
    from engine import Engine, folder, private, safe
    require(alias == "netgraph", "This helper is for the disposable netgraph pilot only")
    config = config.absolute()
    binary = binary.absolute()
    with verified_binary(binary) as stream, folder(private(config), lock=True):
        v = Engine(config, alias)
        require(v.base == "vault-pilot" and v.vol.name == "VaultTestFixture", "Expected the disposable pilot volume")
        require(v.status()["state"] == "Running", "Start the selected disposable project first")
        require(safe(v.vol / ".pilot-owner").read_text().strip() == str(v.src.parent), "Pilot owner identity differs")
        state = v.state()
        require(state["vm"] == v.vm and v.vm.startswith("roam-"), "VM binding differs")
        boot = v.witness()
        require(BOOT.fullmatch(boot), "Invalid pilot boot identity")
        argv = ["limactl", "shell", "--workdir", "/", v.vm, "/usr/bin/sudo", "-n", "--",
                "/usr/bin/python3", "-I", "-B", "-c", guest_source(), boot]
        result = subprocess.run(argv, stdin=stream, cwd=v.root, env=dict(v.env, ROAM_SERVICE=""),
                                capture_output=True, text=True, timeout=230, check=False)
        require(result.returncode == 0, "Guest refused OpenCode installation")
        rows = [json.loads(line[len(MARKER):]) for line in result.stdout.splitlines() if line.startswith(MARKER)]
        require(rows == [{"version": VERSION, "size": SIZE, "sha256": SHA256, "boot": boot}],
                "Guest did not return the expected OpenCode receipt")
        require(v.status()["state"] == "Running" and v.witness() == boot and v.state() == state,
                "Pilot identity or copy baseline changed during installation")
        return {k: rows[0][k] for k in ("version", "size", "sha256")}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--alias", required=True, choices=["netgraph"])
    parser.add_argument("--binary", required=True, type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(provision(args.config, args.alias, args.binary), sort_keys=True))
    except (OSError, KeyError, TypeError, ValueError, subprocess.TimeoutExpired) as error:
        sys.exit(f"OpenCode installation failed. {error}")
