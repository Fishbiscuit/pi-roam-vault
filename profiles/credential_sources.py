"""Constrain local password-manager commands before upstream AI Vault sees them."""

import hashlib
import os
from pathlib import Path
import re
import shutil
import stat

from engine import safe
from tree import need

MANAGERS = {"op": "1Password", "pass-cli": "Proton Pass", "keepassxc-cli": "KeePassXC"}
FINGERPRINT = re.compile(r"[a-f0-9]{64}")
MACH_O = {bytes.fromhex(prefix) for prefix in ("cffaedfe", "feedfacf", "cafebabe", "bebafeca", "cafebabf", "bfbafeca")}


def manager_arguments(command, home):
    need(type(command) is list and command and all(
        type(arg) is str and arg.isprintable() and 0 < len(arg) <= 1024 for arg in command),
        "Invalid password-manager command")
    name = command[0]
    need(name in MANAGERS, "The credential command must use an enrolled password manager")
    args = command[1:]
    if name == "keepassxc-cli":
        need(len(args) == 6 and args[:4] == ["show", "-s", "-a", "password"],
             "KeePassXC enrollment requires the upstream read-only password-field form")
        database = Path(args[4])
        if not database.is_absolute():
            database = home / database
        label = args[5]
        need(database.suffix.lower() == ".kdbx" and ".." not in database.parts
             and not label.startswith("-") and label.strip() == label)
        return name, [*args[:4], str(database), label], database
    verb, scheme = (["read"], "op://") if name == "op" else (["item", "view"], "pass://")
    need(args[:-1] == verb and args[-1].startswith(scheme), "Use the upstream read-only field command")
    fields = args[-1][len(scheme):].split("/")
    need(len(fields) == 3 and all(field and field not in {".", ".."}
                                  and "?" not in field and "#" not in field and "\\" not in field
                                  and field.strip() == field for field in fields),
         "Use a single exact vault, item and field reference")
    return name, args, None


def binary_digest(executable):
    need(executable.resolve() == executable)
    path = safe(executable)
    before = path.stat()
    need(before.st_uid in (0, os.getuid()) and not before.st_mode & 0o022
         and os.access(path, os.X_OK) and before.st_size <= 160 * 1024 * 1024,
         "Password-manager executable must be locally installed and owner-controlled")
    digest = hashlib.sha256()
    with path.open("rb") as src:
        magic = src.read(4)
        need(magic in MACH_O, "Use a native macOS password-manager executable")
        digest.update(magic)
        while block := src.read(1024 * 1024):
            digest.update(block)
        meta = os.fstat(src.fileno())
    after = path.stat()
    identity = lambda info: (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
    need(identity(before) == identity(meta) == identity(after), "Password-manager executable changed during review")
    return digest.hexdigest()


def resolve_command(command, pins, *, home, path, blocked):
    name, args, database = manager_arguments(command, home)
    need(name in pins, "Enroll that password manager explicitly with its executable digest")
    executable = shutil.which(name, path=path)
    need(executable is not None, "The enrolled password manager is unavailable")
    resolved = Path(executable).resolve(strict=True)
    need(resolved.name == name and not blocked(resolved), "Move the password manager outside project and Vault data")
    need(binary_digest(resolved) == pins[name], "Password-manager executable did not match its enrolled digest")
    if database is not None:
        need(not blocked(database) and database.resolve(strict=True) == database,
             "KeePassXC database must be a private host file outside the project")
        meta = safe(database).stat()
        need(meta.st_uid == os.getuid() and not meta.st_mode & (stat.S_IWGRP | stat.S_IWOTH))
    return [str(resolved), *args], name


def parse_pins(values):
    pins = {}
    for item in values:
        name, separator, digest = item.partition("=")
        need(separator and name in MANAGERS and FINGERPRINT.fullmatch(digest) and name not in pins,
             "Use --manager-pin NAME=SHA256 for an allowlisted password manager")
        pins[name] = digest
    return pins
