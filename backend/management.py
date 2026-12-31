"""Roam owner approvals for a registered disk. The client never supplies a VM name."""
import json
import os
import re
from desktop import run_linux_shell
from engine import checkcfg, digest, need, private, read, safe

REPAIR = "linux/repair-current"
STOP = "linux/stop-running"
ACTIONS = (REPAIR, STOP)


def snapshot(v, name, row):
    need(re.fullmatch(r"roam-[a-f0-9]{14}", name))
    checkcfg(row, name, inspect_broken=True)
    entry = private(v.lima / name)
    record = private(private(v.vol / "roam") / name) / "manifest.json"
    manifest = read(record)
    directory = entry.stat()
    disk = safe(entry / "disk").stat()
    config = safe(entry / "lima.yaml")
    need(config.stat().st_size <= 1024 * 1024)
    signature = digest(config.read_bytes())
    need(manifest["vm"] == name and manifest["disk"] == disk.st_ino and manifest["config"] == signature)
    # Lima changes the boot session on restart, even if it reuses the disk.
    boot = entry / "boot-session.tmp"
    session = None
    if os.path.lexists(boot):
        need(safe(boot).stat().st_size <= 256)
        session = digest(boot.read_bytes())
    need(row["status"] != "Running" or session is not None)
    return (directory.st_dev, directory.st_ino, disk.st_dev, disk.st_ino,
            signature, digest(record.read_bytes()), session)


def reviewed_targets(v, action):
    need(v.base == "vault-base" and v.c.get("desktop") and action in ACTIONS)
    rows = v.machines()
    if action == REPAIR:
        need(rows[v.vm]["status"] == "Broken")
        return {v.vm: snapshot(v, v.vm, rows[v.vm])}
    need(v.status()["state"] in ("Running", "Stopped", "New"))
    # Only project VMs enrolled in this same private Roam configuration.
    projects = read(v.root / "vault.json")["projects"]
    names = {"roam-" + digest((alias + "\n" + project["source"]).encode())[:14]
             for alias, project in projects.items()}
    running = sorted(name for name in names if rows.get(name, {}).get("status") == "Running")
    need(len(running) <= 16)
    return {name: snapshot(v, name, rows[name]) for name in running}


def plan(v, action):
    targets = reviewed_targets(v, action)
    key = digest(json.dumps([v.c, v.alias, v.vm, action, targets], sort_keys=True).encode())
    if action == REPAIR:
        body = ("Repair " + v.vm + "? Lima reports this project VM as Broken. "
                "AI Vault will force-stop it. Unsaved work can be lost. The disk stays in place. "
                "Start the VM separately after repair.")
    elif targets:
        body = ("Stop these running project VMs enrolled in this configuration? "
                "Running jobs will be interrupted. Disks are retained. Shared and named profiles "
                "are managed separately.\n\n" + "\n".join(targets))
    else:
        body = "No enrolled project VMs are running. Check the Linux inventory for other machines."
    return {"body": body, "key": key}, targets


def execute(v, action, key):
    review, targets = plan(v, action)
    need(review["key"] == key)
    for name, identity in targets.items():
        row = v.machines()[name]
        need(row["status"] == ("Broken" if action == REPAIR else "Running"))
        need(snapshot(v, name, row) == identity)
        shell = "shell/ai-sandbox.zsh"
        need(digest(safe(v.src / shell).read_bytes()) == v.c["pins"][shell])
        run_linux_shell(v, "vault-repair" if action == REPAIR else "vault-stop",
                        name, failed="Linux maintenance refused")
        row = v.machines()[name]
        need(row["status"] == "Stopped" and snapshot(v, name, row)[:-1] == identity[:-1])
    if action == REPAIR:
        return {"summary": v.vm + " is stopped. The original disk is attached. Start it separately."}
    return {"summary": "Stopped project VMs: " + ", ".join(targets) if targets else review["body"]}
