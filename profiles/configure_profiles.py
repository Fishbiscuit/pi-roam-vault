"""Configure and review an optional AI Vault profile as the local owner."""
from argparse import ArgumentParser, REMAINDER
from pathlib import Path
import os
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from profile_backend import MODES, Profiles, enroll, folder
from credential_sources import parse_pins


def main():
    parser = ArgumentParser()
    parser.add_argument("--config", type=Path, default=Path.home() / ".config/pi-roam-vault")
    subcommands = parser.add_subparsers(dest="command", required=True)
    subcommands.add_parser("list")
    add = subcommands.add_parser("enroll")
    add.add_argument("alias")
    add.add_argument("mode", choices=MODES)
    add.add_argument("--source", type=Path)
    vm_scope = add.add_mutually_exclusive_group()
    vm_scope.add_argument("--vm-name", default="")
    vm_scope.add_argument("--shared-vm", default="")
    add.add_argument("--public-project", default="", metavar="ENROLLED_ALIAS",
                     help="Use the matching prior public-project manifest with backend limits, for linux-copy")
    add.add_argument("--ai-providers", action="store_true")
    add.add_argument("--service", action="append", default=[])
    add.add_argument("--github", default="")
    add.add_argument("--manager-pin", action="append", default=[])
    add.add_argument("--command", dest="argv", nargs=REMAINDER, required=True)
    review = subcommands.add_parser("review")
    review.add_argument("alias")
    review.add_argument("receipt")
    apply_copy = subcommands.add_parser("apply")
    apply_copy.add_argument("alias")
    apply_copy.add_argument("receipt")
    apply_copy.add_argument("--destination", type=Path, required=True)
    for action in ("run", "stop", "pull", "repair"):
        method = subcommands.add_parser(action)
        method.add_argument("alias")

    args = parser.parse_args()
    os.umask(0o077)
    root = Path(os.path.abspath(args.config))
    host = Profiles(root, local_terminal=True)
    if args.command == "enroll":
        enroll(root, args.alias, args.mode, args.source, args.argv, ai_providers=args.ai_providers,
               services=args.service, github=args.github, manager_pins=parse_pins(args.manager_pin),
               vm_name=args.vm_name, shared_vm=args.shared_vm, public_project=args.public_project)
        print("Enrolled", args.alias)
    elif args.command == "list":
        for item in host.list_profiles():
            print(item["alias"], item["title"])
    elif args.command == "review":
        with folder(root, lock=True):
            print(host.review_path(args.alias, args.receipt))
    elif args.command == "apply":
        if not sys.stdin.isatty() or not sys.stdout.isatty():
            sys.exit("Use an interactive owner terminal")
        destination = Path(os.path.abspath(args.destination))
        with folder(root, lock=True):
            key, changes = host.apply_plan(args.alias, args.receipt, destination)
            print("Reviewed snapshot files", host.review_path(args.alias, args.receipt))
        print("Disposable destination", destination)
        for label, paths in changes.items():
            print(label + (" (kept in destination)" if label == "omitted" else ""))
            for path in paths:
                print("  " + path)
        expected = "APPLY " + args.receipt
        if input(f"Type {expected} to confirm: ") != expected:
            sys.exit("Cancelled")
        with folder(root, lock=True):
            backup = host.apply_review(args.alias, args.receipt, destination, key)
        print("Previous disposable folder retained at", backup)
    else:
        with folder(root, lock=True):
            plan = host.plan(args.alias, args.command)
        print(plan["body"], flush=True)
        if not sys.stdin.isatty() or input("Type the profile alias to approve: ") != args.alias:
            sys.exit("Cancelled")
        with folder(root, lock=True):
            result = host.execute(args.alias, args.command, plan["key"])
        print(result["text"])
        if result.get("review"):
            print("Review ID", result["review"])
        if result.get("code"):
            sys.exit(1)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, RuntimeError) as error:
        # Local callers may see bounded configuration errors. Raw process output is never emitted.
        detail = str(error) if type(error) is ValueError else "Check the local profile and its prerequisites."
        sys.exit(f"Profile refused. {detail}")
