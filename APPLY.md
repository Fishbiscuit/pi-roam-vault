# Apply a reviewed snapshot locally

Pi Roam stages snapshots in the encrypted Vault. The optional `apply.py` command verifies the latest stage against its upstream receipt and baseline, previews the full diff and writes only after the project owner types the exact confirmation in a local terminal. It checks the destination, consent and receipt again before writing. Use the same macOS account and private configuration that enrolled the project.

## Try it on a disposable copy

The copy must still contain the enrolled baseline. The stage must already have been reviewed and pulled through Roam. Use an absolute path for the private configuration.

```sh
COPY_PARENT="$(mktemp -d)"
/bin/cp -R "/absolute/path/to/disposable-test-source" "$COPY_PARENT/project"
python3 -I -B apply.py --config "/absolute/path/to/private-config" --alias demo --into "$COPY_PARENT/project"
```

Check the destination and every change. Type the displayed `APPLY` line, including its digest, or press Control-C to cancel. The command prints the number of verified changes. Compare the result to the verified stage. The enrolled source is unchanged when `--into` selects the separate baseline copy.

Omit `--into` only when you intend to update the enrolled source itself. After a successful apply to that source, the active Vault VM will still hold its original copy baseline. Continue work from a freshly enrolled project copy to establish a new baseline.

## Supported changes

The command accepts bounded text replacements and additions, including new directories needed for added files. It refuses deletions, skipped project paths, links, special files, case collisions, drift, access control lists and unsupported file metadata. Replacements retain their ordinary permissions and group. On macOS, the sole system-managed provenance attribute is accepted only if the replacement retains its exact value. The command requires terminal input and has no force or noninteractive option.

For a recoverable failure, the command restores files already changed and removes directories it created if they are still empty. Changes across several files are not a single filesystem transaction. Close other writers before applying. If a concurrent writer prevents rollback, or if the process is killed, inspect the adjacent `.vault-apply-*` directory before attempting recovery. Its `paths.json` maps numbered `.old` backups to project paths. The tool does not overwrite a conflicting file during rollback.

Run the synthetic tests with `python3 -I -B test/apply_test.py`.
