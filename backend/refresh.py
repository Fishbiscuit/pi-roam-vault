"""Enroll a new copy alias while leaving the prior Roam workspace and disk intact."""

from dataclasses import dataclass
import json
import os
import re
import tempfile
from pathlib import Path

from engine import Engine, check_argv, checkcfg, digest, manifest, need, private, read, safe, save, scan


ALIAS = re.compile(r"[a-z][a-z0-9-]{0,30}")
MANAGED_VM = re.compile(r"roam-[a-f0-9]{14}")


@dataclass(frozen=True)
class Prepared:
    review: dict
    config: dict
    project: dict


def identity(path):
    info = path.lstat()
    return info.st_dev, info.st_ino


def old_disk(v):
    need(v.base == "vault-base" and MANAGED_VM.fullmatch(v.vm), "Choose a managed Linux copy VM")
    need(v.status()["state"] == "Stopped", "Stop the previous VM before enrolling a new copy")
    instance = private(v.vmstate)
    store = private(v.store)
    baseline = instance / ".copy-baseline"
    need(not os.path.lexists(instance / ".copy-lock"), "A workspace copy is already in progress")
    record_file = safe(v.record)
    record = read(record_file)
    disk = safe(instance / "disk")
    configuration = safe(instance / "lima.yaml")
    need(configuration.stat().st_size <= 1024 * 1024, "Lima configuration exceeds its size limit")
    check = digest(configuration.read_bytes())
    need(record["vm"] == v.vm and record["disk"] == disk.stat().st_ino and record["config"] == check
         and record["generation"] == v.generation(), "Previous VM identity changed")
    need(manifest(scan(v.mirror)) == manifest(scan(baseline)) == record["base"],
         "Previous VM baseline has changed")
    reviewed = private(v.stage)
    # The receipt binds only identities of the retained artifacts. It reads no
    # guest data and never changes the old source, review files or disk.
    return (
        identity(instance), identity(store), identity(disk), check,
        identity(reviewed), identity(record_file), digest(record_file.read_bytes()), record["generation"],
    )


def inspect(v, new_alias):
    need(type(new_alias) is str and ALIAS.fullmatch(new_alias) and new_alias != v.alias,
         "Choose a distinct lowercase alias")
    location = safe(private(v.root) / "vault.json")
    info = location.stat()
    need(info.st_uid == os.getuid() and not info.st_mode & 0o077, "Vault configuration must be private")
    config = read(location)
    projects = config["projects"]
    need(new_alias not in projects and projects.get(v.alias) == v.project
         and {**config, "projects": {v.alias: v.project}} == v.c, "Project enrollment changed")
    previous = old_disk(v)
    source_id = identity(v.source)
    files = manifest(scan(v.source, True))
    need(files and source_id == identity(v.source), "Source folder changed during review")

    host = v.machines()
    template = checkcfg(host[v.base], v.base, template=True)
    template_dir = private(v.lima / v.base)
    template_config = safe(template_dir / "lima.yaml")
    need(template_config.stat().st_size <= 1024 * 1024)
    template_witness = (
        identity(template_dir), identity(safe(template_dir / "disk")),
        digest(template_config.read_bytes()), template["config"],
    )
    need(not any(template_dir.glob(".copy-*")), "Use a clean Linux base without inherited copy files")
    new_vm = "roam-" + digest((new_alias + "\n" + str(v.source)).encode())[:14]
    need(new_vm != v.vm and new_vm not in host
         and not os.path.lexists(v.lima / new_vm)
         and not os.path.lexists(v.vol / "roam" / new_vm), "The new copy name is already in use")
    test = check_argv(list(v.argv))
    project = {
        "source": str(v.source), "test": test,
        "providers": False, "agent": "off", "provider": None, "model": None, "command": "off",
    }
    witness = [config, identity(location), previous, source_id, files, template_witness, project, new_alias, new_vm]
    key = digest(json.dumps(witness, sort_keys=True, ensure_ascii=False).encode())
    body = (
        f"Enroll {new_alias} as a new Linux copy ({new_vm})?\n\n"
        f"The stopped VM {v.vm}, its disk and its existing review snapshots stay in place. "
        "The new alias carries no prior grants, provider or service access. You can create and start "
        "its VM in Machines in separate approvals. Review the current source files below.\n\n"
        f"Configured test\n{' '.join(test)}\n\n"
        f"Files for the new copy ({len(files)})\n" + "\n".join(files)
    )
    return Prepared({"body": body, "key": key, "alias": new_alias, "vm": new_vm}, config, project)


def plan(v, new_alias):
    """Read the copy enrollment plan under the caller's broker configuration lock."""
    return inspect(v, new_alias).review


def execute(v, new_alias, key):
    """Commit only the new alias after the owner's reviewed plan is still current."""
    prepared = inspect(v, new_alias)
    need(type(key) is str and key == prepared.review["key"], "The approved copy enrollment changed")
    candidate = {**prepared.config, "projects": {**prepared.config["projects"], new_alias: prepared.project}}
    # Validate through the same constructor as standard enrollment before saving
    # the config. The temporary config never contains a staged file or VM disk.
    with tempfile.TemporaryDirectory(prefix="copy-enrollment-", dir=v.root) as directory:
        root = Path(directory)
        save(root / "vault.json", candidate)
        replacement = Engine(root, new_alias)
        need(replacement.status()["state"] == "New" and replacement.vm == prepared.review["vm"],
             "The new copy is no longer available")
    need(inspect(v, new_alias).review["key"] == key, "The reviewed source or VM changed before enrollment")
    save(v.root / "vault.json", candidate)
    vm = prepared.review["vm"]
    return {
        "alias": new_alias, "vm": vm,
        "summary": f"Enrolled {new_alias} ({vm}). Add that alias in Machines and approve Start to create its VM. "
                   f"The prior stopped VM {v.vm} and its review snapshots remain available for recovery.",
    }
