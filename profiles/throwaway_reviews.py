"""Local sealed review and explicit no-deletion apply for disposable project copies."""

from pathlib import Path
import ctypes
import json
import os
import secrets
import sys

from engine import private, read, safe, save
from tree import digest, folder, manifest, materialize, need, scan


def snapshot_tree(path):
    private(path)
    with folder(path) as directory:
        if not os.listdir(directory):
            return {}
    return scan(path)


def version(record):
    return digest(json.dumps(record, sort_keys=True).encode())


def seal(stage, reviews, alias, baseline):
    retained = snapshot_tree(stage)
    code = secrets.token_hex(12)
    review = reviews / code
    review.mkdir(mode=0o700)
    stage.rename(review / "files")
    record = {"version": 1, "alias": alias,
              "baseline": manifest(baseline), "retained": manifest(retained)}
    save(review / "receipt.json", record)
    return code


def inspect(path, alias):
    path = private(path)
    file = safe(path / "receipt.json")
    need(file.stat().st_uid == os.getuid() and not file.stat().st_mode & 0o077,
         "Snapshot receipt is not private")
    receipt = read(file)
    need(receipt["alias"] == alias and receipt["version"] == 1)
    files = snapshot_tree(path / "files")
    need(manifest(files) == receipt["retained"], "Snapshot changed after staging")
    return receipt, files


def summarize(receipt):
    baseline, retained = receipt["baseline"], receipt["retained"]
    return {
        "added": sorted(retained.keys() - baseline.keys()),
        "modified": sorted(path for path in retained.keys() & baseline.keys()
                           if retained[path] != baseline[path]),
        "omitted": sorted(baseline.keys() - retained.keys()),
    }


def plan_apply(path, alias, destination):
    receipt, files = inspect(path, alias)
    before = scan(destination)
    need(manifest(before) == receipt["baseline"], "The disposable destination must match the original copied snapshot")
    expected = {**before, **files}  # Omitted guest files never delete destination files.
    need(len({path.casefold() for path in expected}) == len(expected), "Case-insensitive file collision")
    info = destination.stat()
    key = version([receipt, str(destination), info.st_dev, info.st_ino])
    return key, summarize(receipt), expected


def exchange(parent, destination, replacement):
    # Darwin's atomic directory swap keeps the complete previous destination as a separate backup.
    need(sys.platform == "darwin", "Disposable apply requires macOS directory exchange")
    lib = ctypes.CDLL(None, use_errno=True)
    rename = lib.renameatx_np
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    rename_swap = 0x00000002
    if rename(parent, os.fsencode(destination), parent, os.fsencode(replacement), rename_swap):
        failure = ctypes.get_errno()
        raise OSError(failure, os.strerror(failure))


def apply(path, alias, destination, key):
    # Lock peer apply commands. An independently changing editor or process remains outside this lock.
    with folder(destination.parent, lock=True) as parent:
        fresh, _, expected = plan_apply(path, alias, destination)
        need(key == fresh, "Apply plan changed after confirmation")
        new = destination.parent / (".roam-before-" + secrets.token_hex(12))
        materialize(new, expected)
        need(plan_apply(path, alias, destination)[0] == key, "Destination changed during preparation")
        exchange(parent, destination.name, new.name)
        need(scan(destination) == expected, "Verify the new copy and its retained backup")
    return new
