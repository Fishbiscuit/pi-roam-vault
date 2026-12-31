"""Manually apply one verified AI Vault snapshot from a local terminal."""

from __future__ import annotations

import argparse
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import ctypes
import errno
import difflib
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent / "backend"))
from engine import Engine, private, safe
from tree import folder, manifest, readfile, scan, valid


SKIPPED = {".git", "node_modules", "__pycache__", ".venv", ".ds_store",
           ".env", ".cache", "dist", "build"}
MAX_DIFF = 256 * 1024
PROVENANCE = b"com.apple.provenance"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def identity(info):
    return info.st_dev, info.st_ino


def ordinary_dir(info):
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
            and not info.st_mode & 0o022, "Target directories must be owner-controlled")


def canonical(path):
    require(path.is_absolute() and path.resolve() == path, "Use an absolute, symlink-free destination")
    return path


def fragments(path):
    parts = valid(path)
    require(not any(piece.casefold() in SKIPPED for piece in parts), "Excluded path in snapshot")
    return parts


def has_name(directory, name):
    names = os.listdir(directory)
    same = [entry for entry in names if entry.casefold() == name.casefold()]
    require(not same or same == [name], "Case-insensitive destination collision")
    return bool(same)


def file_info(directory, name):
    info = os.stat(name, dir_fd=directory, follow_symlinks=False)
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1
            and not info.st_mode & 0o7022 and not getattr(info, "st_flags", 0),
            "Existing files must be ordinary owner-controlled files")
    return info


def check_metadata(descriptor, file=False):
    if sys.platform != "darwin":
        require(hasattr(os, "listxattr") and not os.listxattr(descriptor), "Unsupported destination metadata")
        return
    libc = ctypes.CDLL(None, use_errno=True)
    libc.acl_get_fd_np.argtypes = (ctypes.c_int, ctypes.c_uint)
    libc.acl_get_fd_np.restype = ctypes.c_void_p
    libc.acl_free.argtypes = (ctypes.c_void_p,)
    ctypes.set_errno(0)
    acl = libc.acl_get_fd_np(descriptor, 0x00000100)  # ACL_TYPE_EXTENDED on Darwin.
    if acl:
        libc.acl_free(acl)
        raise ValueError("Access control lists on changed destination paths are unsupported")
    require(ctypes.get_errno() == errno.ENOENT, "Could not verify destination access control list")
    if file:
        libc.flistxattr.argtypes = (ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int)
        libc.flistxattr.restype = ctypes.c_ssize_t
        length = libc.flistxattr(descriptor, None, 0, 0)
        if length == 0:
            return None
        require(length == len(PROVENANCE) + 1, "Unsupported extended attributes on changed file")
        names = ctypes.create_string_buffer(length)
        require(libc.flistxattr(descriptor, names, length, 0) == length and names.value == PROVENANCE,
                "Unsupported extended attributes on changed file")
        libc.fgetxattr.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t,
                                   ctypes.c_uint32, ctypes.c_int)
        libc.fgetxattr.restype = ctypes.c_ssize_t
        size = libc.fgetxattr(descriptor, PROVENANCE, None, 0, 0, 0)
        require(0 < size <= 64, "Invalid macOS provenance attribute")
        contents = ctypes.create_string_buffer(size)
        require(libc.fgetxattr(descriptor, PROVENANCE, contents, size, 0, 0) == size,
                "Could not read macOS provenance attribute")
        return contents.raw
    return None


def match_provenance(descriptor, expected):
    current = check_metadata(descriptor, file=True)
    if current == expected:
        return
    require(sys.platform == "darwin" and expected is not None,
            "The replacement's macOS provenance differs from the original")
    libc = ctypes.CDLL(None, use_errno=True)
    libc.fsetxattr.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t,
                              ctypes.c_uint32, ctypes.c_int)
    libc.fsetxattr.restype = ctypes.c_int
    contents = ctypes.create_string_buffer(expected)
    require(libc.fsetxattr(descriptor, PROVENANCE, contents, len(expected), 0, 0) == 0
            and check_metadata(descriptor, file=True) == expected,
            "Could not preserve macOS provenance on the replacement")


def check_file_metadata(directory, name, info):
    descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    try:
        require(identity(os.fstat(descriptor)) == identity(info), "Destination file was replaced")
        return check_metadata(descriptor, file=True)
    finally:
        os.close(descriptor)


@contextmanager
def parent_directory(root, parts, created=None):
    with ExitStack() as stack:
        current = root
        visited = []
        for part in parts:
            visited.append(part)
            if not has_name(current, part):
                require(created is not None, "Destination directory is missing")
                os.mkdir(part, 0o755, dir_fd=current)
                info = os.stat(part, dir_fd=current, follow_symlinks=False)
                created.append((tuple(visited), identity(info)))
            current = stack.enter_context(folder(part, current))
            ordinary_dir(os.fstat(current))
            check_metadata(current)
            require(os.fstat(current).st_dev == os.fstat(root).st_dev, "Destination crosses a filesystem boundary")
        yield current


@dataclass
class Write:
    path: str
    original: str | None
    new: str
    before: os.stat_result | None = None
    provenance: bytes | None = None
    installed: tuple | None = None
    moved: bool = False


def diff_text(before, after):
    result = []
    for name in sorted(after):
        if before.get(name) == after[name]:
            continue
        fragments(name)
        previous = before.get(name)
        changed = after[name]
        for text in (previous or "", changed):
            require(all(character.isprintable() or character in "\t\r\n" for character in text),
                    "This diff contains characters that cannot be safely displayed")
        result.append(("Create " if previous is None else "Edit ") + name + "\n")
        lines = difflib.unified_diff((previous or "").splitlines(keepends=True), changed.splitlines(keepends=True),
                                     "/dev/null" if previous is None else "before/" + name, "after/" + name)
        for line in lines:
            result.append(line.replace("\\", "\\\\").replace("\r", "\\r")
                          + ("" if line.endswith("\n") else "\n\\ No newline at end of file\n"))
    diff = "".join(result)
    require(diff and len(diff.encode()) <= MAX_DIFF, "No supported changes or the complete diff is too large")
    return diff


@dataclass(frozen=True)
class Review:
    target: Path
    inode: tuple
    before: dict
    after: dict
    stage_id: str
    diff: str
    fingerprint: str

    @property
    def phrase(self):
        return "APPLY " + self.fingerprint


def make_review(target, before, after, stage_id, receipt_hash):
    target = canonical(target)
    root_info = target.lstat()
    ordinary_dir(root_info)
    require(set(before) <= set(after), "Snapshots containing file deletions cannot be applied")
    for name in after:
        fragments(name)
    diff = diff_text(before, after)
    token = {
        "target": str(target), "directory": identity(root_info), "stage": stage_id,
        "source": manifest(before), "snapshot": manifest(after), "receipt": receipt_hash, "diff": diff,
    }
    signed = json.dumps(token, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return Review(target, identity(root_info), before, after, stage_id, diff, hashlib.sha256(signed).hexdigest())


def disjoint(first, second):
    return not first.is_relative_to(second) and not second.is_relative_to(first)


def read_review(engine, target):
    require(engine.status()["state"] in ("Running", "Stopped"), "Open the enrolled AI Vault volume first")
    stage_files = engine.verify_review()
    state = engine.state()
    target = canonical(target)
    if target != engine.source:
        for excluded in (engine.source, engine.root, engine.src, engine.vol, engine.image):
            require(disjoint(target, excluded), "Disposable copy overlaps an enrolled or protected location")
    before = scan(target, True)
    after = scan(stage_files)
    require(manifest(before) == state["base"], "Local destination has drifted from the reviewed baseline")
    require(manifest(after) == state["reviews"][-1] == state["files"], "Latest reviewed snapshot has drifted")
    receipt = safe(stage_files.parent / "receipt.json").read_bytes()
    return make_review(target, before, after, stage_files.parent.name, hashlib.sha256(receipt).hexdigest())


def open_leaf(root, parts, created=None):
    return parent_directory(root, parts[:-1], created)


def preflight(root, write):
    parts = fragments(write.path)
    with ExitStack() as stack:
        current = root
        for part in parts[:-1]:
            if not has_name(current, part):
                require(write.original is None, "Destination directory changed")
                return
            current = stack.enter_context(folder(part, current))
            ordinary_dir(os.fstat(current))
            check_metadata(current)
            require(os.fstat(current).st_dev == os.fstat(root).st_dev, "Destination crosses a filesystem boundary")
        leaf = parts[-1]
        exists = has_name(current, leaf)
        if write.original is None:
            require(not exists, "New file already exists")
        else:
            require(exists, "Existing file moved")
            write.before = file_info(current, leaf)
            write.provenance = check_file_metadata(current, leaf, write.before)
            require(readfile(current, leaf) == write.original.encode(), "Existing file changed")


def prepare_new(transaction, writes):
    for index, write in enumerate(writes):
        with (transaction / f"{index}.new").open("xb") as handle:
            handle.write(write.new.encode())
            if write.before is not None:
                os.fchown(handle.fileno(), -1, write.before.st_gid)
                match_provenance(handle.fileno(), write.provenance)
            os.fchmod(handle.fileno(), stat.S_IMODE(write.before.st_mode) if write.before is not None else 0o644)
            handle.flush()
            os.fsync(handle.fileno())


def install_one(root, scratch, created, index, write):
    parts = fragments(write.path)
    leaf = parts[-1]
    with open_leaf(root, parts, created) as parent:
        exists = has_name(parent, leaf)
        if write.original is None:
            require(not exists, "New file collided after approval")
        else:
            require(exists and identity(file_info(parent, leaf)) == identity(write.before)
                    and readfile(parent, leaf) == write.original.encode()
                    and stat.S_IMODE(file_info(parent, leaf).st_mode) == stat.S_IMODE(write.before.st_mode),
                    "Existing file changed after approval")
            require(check_file_metadata(parent, leaf, write.before) == write.provenance,
                    "Destination metadata changed after approval")
            os.rename(leaf, f"{index}.old", src_dir_fd=parent, dst_dir_fd=scratch)
            write.moved = True
            require(identity(file_info(scratch, f"{index}.old")) == identity(write.before)
                    and readfile(scratch, f"{index}.old") == write.original.encode(),
                    "Existing file changed during replacement")
        fresh = f"{index}.new"
        fresh_inode = identity(file_info(scratch, fresh))
        os.link(fresh, leaf, src_dir_fd=scratch, dst_dir_fd=parent, follow_symlinks=False)
        write.installed = fresh_inode
        os.unlink(fresh, dir_fd=scratch)


def undo(root, scratch, writes, created):
    errors = []
    for index, write in reversed(list(enumerate(writes))):
        if not write.installed and not write.moved:
            continue
        parts = fragments(write.path)
        leaf = parts[-1]
        try:
            with open_leaf(root, parts) as parent:
                if write.installed:
                    info = os.stat(leaf, dir_fd=parent, follow_symlinks=False)
                    require(identity(info) == write.installed and stat.S_ISREG(info.st_mode)
                            and readfile(parent, leaf) == write.new.encode(), "Applied file changed during rollback")
                    os.unlink(leaf, dir_fd=parent)
                if write.moved:
                    os.link(f"{index}.old", leaf, src_dir_fd=scratch, dst_dir_fd=parent, follow_symlinks=False)
                    os.unlink(f"{index}.old", dir_fd=scratch)
        except (OSError, ValueError):
            errors.append(write.path)
    for parts, inode in reversed(created):
        try:
            with open_leaf(root, parts) as parent:
                info = os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)
                require(stat.S_ISDIR(info.st_mode) and identity(info) == inode,
                        "New directory changed during rollback")
                os.rmdir(parts[-1], dir_fd=parent)
        except (OSError, ValueError):
            errors.append("/".join(parts))
    return errors


def apply_review(review):
    writes = [Write(path, review.before.get(path), change) for path, change in sorted(review.after.items())
              if review.before.get(path) != change]
    created = []
    with folder(review.target, lock=True) as root:
        ordinary_dir(os.fstat(root))
        check_metadata(root)
        require(identity(os.fstat(root)) == review.inode, "Destination directory changed")
        require(scan(review.target, True) == review.before, "Local destination changed before writing")
        for write in writes:
            preflight(root, write)
        transaction = Path(tempfile.mkdtemp(prefix=".vault-apply-", dir=review.target.parent))
        transaction_inode = identity(transaction.lstat())
        retain_backups = False
        try:
            with folder(transaction) as scratch:
                require(os.fstat(scratch).st_dev == os.fstat(root).st_dev, "Destination does not share its parent's filesystem")
                plan = {str(index): write.path for index, write in enumerate(writes)}
                with (transaction / "paths.json").open("x") as handle:
                    json.dump(plan, handle)
                    handle.write("\n")
                    handle.flush()
                    os.fsync(handle.fileno())
                prepare_new(transaction, writes)
                retain_backups = True
                try:
                    for index, write in enumerate(writes):
                        install_one(root, scratch, created, index, write)
                    require(identity(review.target.lstat()) == review.inode
                            and scan(review.target, True) == review.after,
                            "Destination verification failed after writing")
                except BaseException:
                    retain_backups = bool(undo(root, scratch, writes, created))
                    raise
                else:
                    retain_backups = False
        finally:
            if retain_backups:
                raise ValueError(f"Rollback incomplete. Inspect retained backups in {transaction}.")
            require(identity(transaction.lstat()) == transaction_inode, "Recovery directory was replaced")
            shutil.rmtree(transaction)
    return len(writes)


def confirm(review):
    require(sys.stdin.isatty() and sys.stdout.isatty(), "Host apply requires a local interactive terminal")
    destination = json.dumps(str(review.target))
    print(f"Verified snapshot {review.stage_id}\nDestination {destination}\n")
    print(review.diff, end="")
    print("\nThe preview escapes backslashes and carriage returns.")
    print(f"\nType the following line exactly to apply this review.\n\n{review.phrase}\n")
    return input("Confirmation: ") == review.phrase


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--alias", required=True)
    parser.add_argument("--into", type=Path, help="Apply to a separate local copy matching the enrolled baseline")
    args = parser.parse_args()
    require(os.getuid() != 0, "Run host apply as the local project owner")
    require(sys.stdin.isatty() and sys.stdout.isatty(), "Host apply requires a local interactive terminal")
    config = private(canonical(args.config))
    with folder(config, lock=True):
        engine = Engine(config, args.alias)
        target = engine.source if args.into is None else args.into
        review = read_review(engine, target)
    require(confirm(review), "Confirmation did not match. No files were applied.")
    with folder(config, lock=True):
        current = read_review(Engine(config, args.alias), target)
        require(current.fingerprint == review.fingerprint, "Reviewed snapshot or destination changed. Review it again.")
        count = apply_review(current)
    print(f"Applied and verified {count} reviewed file changes.")


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        sys.exit("Host apply cancelled.")
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        sys.exit(f"Host apply refused. {error if isinstance(error, ValueError) else 'Check the private configuration, verified snapshot and destination.'}")
