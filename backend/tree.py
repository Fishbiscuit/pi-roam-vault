"""Shared descriptor-based project reader. Trust the configured root, never a requested path."""

import base64
import binascii
import contextlib
import fcntl
import hashlib
import json
import os
import re
import secrets
import stat
import sys
from pathlib import Path


MAX_FILE = 1024 * 1024
MAX_TREE = 16 * 1024 * 1024
MAX_FILES = 4096
MAX_ENTRIES = 16384
MAX_PATH = 512
MAX_DEPTH = 24
MAX_B64_FILE = 4 * ((MAX_FILE + 2) // 3)
MAX_B64_TREE = 4 * ((MAX_TREE + 2) // 3) + MAX_FILES * 4
GUEST_WIRE_LIMIT = 8 * 1024 * 1024
EXCLUDED = frozenset({
    ".git", "node_modules", "__pycache__", ".venv", ".DS_Store", ".env", ".cache", "dist", "build",
})
COMPONENT = r"[A-Za-z0-9_][A-Za-z0-9_.+-]{0,95}"
SENSITIVE = r"(?i)(id_(rsa|ecdsa|ed25519|dsa)|credentials|service-account|node_modules$|__pycache__$|.*\.(pem|p8|p12|key|pfx|tfstate(?:\..*)?|tfvars|mobileprovision)$)"


def need(value, reason="refused"):
    if not value:
        raise ValueError(reason)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def valid(name):
    need(type(name) is str and len(name) <= MAX_PATH)
    parts = name.split("/")
    need(0 < len(parts) <= MAX_DEPTH)
    for part in parts:
        need(re.fullmatch(COMPONENT, part) and not part.endswith("."))
        need(not re.match(SENSITIVE, part))
    return parts


def meta(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size,
            info.st_nlink, info.st_mtime_ns, info.st_ctime_ns)


@contextlib.contextmanager
def folder(name, fd=None, lock=False):
    descriptor = os.open(name, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd)
    try:
        if lock:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield descriptor
        need(meta(os.fstat(descriptor))[:2] == meta(os.stat(name, dir_fd=fd, follow_symlinks=False))[:2])
    finally:
        os.close(descriptor)


@contextlib.contextmanager
def project_root(base):
    """Open each ancestor without following links, including during concurrent renames."""
    need(base.is_absolute() and base.resolve() == base)
    with contextlib.ExitStack() as directories:
        directory = directories.enter_context(folder(base.anchor))
        for name in base.parts[1:]:
            directory = directories.enter_context(folder(name, directory))
        yield directory


def readfile(fd, name):
    before = os.stat(name, dir_fd=fd, follow_symlinks=False)
    need(os.fstat(fd).st_dev == before.st_dev and stat.S_ISREG(before.st_mode)
         and before.st_nlink == 1 and before.st_size <= MAX_FILE)
    handle = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    try:
        need(meta(before) == meta(os.fstat(handle)))
        chunks = bytearray()
        while len(chunks) <= before.st_size:
            more = os.read(handle, before.st_size + 1 - len(chunks))
            if not more:
                break
            chunks.extend(more)
        need(len(chunks) == before.st_size and meta(before) == meta(os.fstat(handle))
             == meta(os.stat(name, dir_fd=fd, follow_symlinks=False)))
        return bytes(chunks)
    finally:
        os.close(handle)


def entries(fd):
    names = []
    with os.scandir(fd) as source:
        for item in source:
            need(len(names) < MAX_ENTRIES)
            names.append(item.name)
    need(len({name.casefold() for name in names}) == len(names))
    return sorted(names)


def scan(base, source=False):
    files = {}
    count = total = 0

    def walk(fd, prefix):
        nonlocal count, total
        before = meta(os.fstat(fd))
        for name in entries(fd):
            current = os.stat(name, dir_fd=fd, follow_symlinks=False)
            need(current.st_dev == before[0] and not stat.S_ISLNK(current.st_mode))
            if source and name in EXCLUDED:
                need(stat.S_ISDIR(current.st_mode) or stat.S_ISREG(current.st_mode))
                continue
            key = prefix + name
            valid(key)
            count += 1
            need(count <= MAX_ENTRIES)
            if stat.S_ISDIR(current.st_mode):
                with folder(name, fd) as sub:
                    need(meta(os.fstat(sub)) == meta(current))
                    walk(sub, key + "/")
            else:
                need(len(files) < MAX_FILES and total + current.st_size <= MAX_TREE)
                data = readfile(fd, name)
                total += len(data)
                need(total <= MAX_TREE)
                text = data.decode("utf-8")
                need("\0" not in text)
                files[key] = text
        need(before == meta(os.fstat(fd)))

    with project_root(base) as fd:
        walk(fd, "")
    need(files)
    return files


def project_paths(files):
    need(type(files) is dict and 0 < len(files) <= MAX_FILES)
    complete = {}
    for name in files:
        parts = valid(name)
        for index in range(1, len(parts) + 1):
            path = "/".join(parts[:index])
            key = path.casefold()
            entry = (path, index != len(parts))
            need(complete.setdefault(key, entry) == entry and len(complete) <= MAX_ENTRIES)


def validate_files(files):
    project_paths(files)
    total = 0
    for text in files.values():
        need(type(text) is str and len(text) <= MAX_FILE and "\0" not in text)
        size = len(text.encode("utf-8"))
        total += size
        need(size <= MAX_FILE and total <= MAX_TREE)


def pack_tree(files):
    validate_files(files)
    return {name: base64.b64encode(text.encode("utf-8")).decode("ascii") for name, text in files.items()}


def unpack_tree(encoded):
    project_paths(encoded)
    files = {}
    total_bytes = encoded_total = 0
    for name, value in encoded.items():
        need(type(value) is str and len(value) <= MAX_B64_FILE)
        encoded_total += len(value)
        need(encoded_total <= MAX_B64_TREE)
        try:
            raw = base64.b64decode(value, validate=True)
        except (ValueError, binascii.Error):
            raise ValueError("Invalid project wire encoding") from None
        total_bytes += len(raw)
        need(len(raw) <= MAX_FILE and total_bytes <= MAX_TREE and b"\0" not in raw)
        files[name] = raw.decode("utf-8")
    return files


def manifest(files):
    return {name: digest(text.encode()) for name, text in sorted(files.items())}


def materialize(base, files):
    validate_files(files)
    need(base.is_absolute() and base.resolve() == base)
    with project_root(base.parent) as parent:
        os.mkdir(base.name, mode=0o700, dir_fd=parent)
        with folder(base.name, parent) as root:
            for name, value in files.items():
                parts = name.split("/")
                with contextlib.ExitStack() as stack:
                    directory = root
                    for part in parts[:-1]:
                        try:
                            os.mkdir(part, mode=0o700, dir_fd=directory)
                        except FileExistsError:
                            pass
                        directory = stack.enter_context(folder(part, directory))
                        need(os.fstat(directory).st_dev == os.fstat(root).st_dev)
                    handle = os.open(parts[-1], os.O_WRONLY | os.O_EXCL | os.O_CREAT | os.O_NOFOLLOW,
                                     0o600, dir_fd=directory)
                    with os.fdopen(handle, "wb") as stream:
                        stream.write(value.encode("utf-8"))
    need(scan(base) == files)


def put(base, name, old, text):
    parts = valid(name)
    data = text.encode()
    need(len(data) <= MAX_FILE and "\0" not in text)
    with contextlib.ExitStack() as stack:
        directory = stack.enter_context(project_root(base))
        device = os.fstat(directory).st_dev
        for part in parts[:-1]:
            directory = stack.enter_context(folder(part, directory))
            need(os.fstat(directory).st_dev == device)
        leaf = parts[-1]
        if old is None:
            handle = os.open(leaf, os.O_WRONLY | os.O_EXCL | os.O_CREAT | os.O_NOFOLLOW, 0o600,
                             dir_fd=directory)
            with os.fdopen(handle, "wb") as stream:
                stream.write(data)
        else:
            before = meta(os.stat(leaf, dir_fd=directory, follow_symlinks=False))
            need(digest(readfile(directory, leaf)) == old)
            pending = ".pending-" + secrets.token_hex(12)
            handle = os.open(pending, os.O_WRONLY | os.O_EXCL | os.O_CREAT | os.O_NOFOLLOW, 0o600,
                             dir_fd=directory)
            try:
                with os.fdopen(handle, "wb") as stream:
                    stream.write(data)
                    stream.flush()
                    os.fsync(stream.fileno())
                need(before == meta(os.stat(leaf, dir_fd=directory, follow_symlinks=False))
                     and digest(readfile(directory, leaf)) == old)
                os.replace(pending, leaf, src_dir_fd=directory, dst_dir_fd=directory)
            finally:
                try:
                    os.unlink(pending, dir_fd=directory)
                except FileNotFoundError:
                    pass
        need(readfile(directory, leaf) == data)
