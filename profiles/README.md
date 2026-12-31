# Optional AI Vault profiles

Optional profiles let the same owner review flow invoke additional modes from the pinned AI Vault checkout. They require a dedicated, unlocked encrypted volume and local enrollment. The default has no enrolled profiles. Use a separate configuration with a clean stopped base.

| Mode | Upstream operation | Project exposure |
|---|---|---|
| Linux live | `vault --name … --no-proxy` with a dedicated encrypted Lima clone | The guest can immediately change the enrolled host directory. |
| Linux copy | `vault --name … --copy --no-proxy` and `vault-pull --name …` | A persistent copy without shared host folders, with reviewed snapshot export. |
| Experimental macOS | `vault --os macos --copy --no-proxy`, `vault-pull --os macos`, `vault-stop --os macos` | Copy and reviewed export from a dedicated macOS clone. |
| Throwaway empty | `ai-tmp --no-proxy shell -s` | Command runs in the cached `ai-ephemeral` microVM with no project directory. |
| Throwaway copy | `ai-tmp --copy --no-proxy shell -s` | Upstream stages a temporary project copy. Any retained changes are available for local review. |
| Throwaway live | `ai-tmp . --no-proxy shell -s` | The temporary VM gets immediate write access to the enrolled folder. |

These optional paths use an owner-enrolled guest command, such as a Python test or Make target. Standard output stays private. Roam receives exit status and an opaque review ID when available. The private config pins the shipped upstream code and validates the source, tool configuration, volume and machine identity. The owner approves a fresh snapshot of the plan. The browser passes aliases and actions only. The credential proxy is off by default. Guest code can still have network access.

## Local setup

With the matching checkout and separate preconfigured Vault, use the installed plugin's private configuration or select it with `--config "$CONFIG"` before the subcommand. Start with a disposable project copy.

```sh
python3 -I -B profiles/configure_profiles.py enroll demo-linux linux-copy \
  --source "$REVIEWED_PROJECT" --command /usr/bin/make test
python3 -I -B profiles/configure_profiles.py list
```

Use `live` for a trusted writable Linux folder, `ephemeral-live` for a throwaway guest with the same folder access, or `ephemeral-copy` for a throwaway project copy. Use `ephemeral-empty` and omit `--source` for a command that needs no project. The entire enrolled live directory is exposed, so enrollment refuses symlinks, hard links, sensitive names, hidden entries and broad paths. Keep a separate copy for this workflow and only run project code you trust.

Linux live and copy require a clean, stopped Linux base. Experimental macOS requires a separate, locally prepared `vault-base-macos` with the upstream readiness marker. Follow Roman's setup on hardware able to run a macOS guest. Apple Container must already be running for a throwaway profile, with the upstream image also tagged `127.0.0.1:1/pi-roam/ai-ephemeral:local`. The companion inspects that exact local tag before approving and before launching. Apple's `container run` can pull missing images. The fixed loopback reference keeps a cache miss from contacting a public registry. Tag an existing prepared image with `container image tag ai-ephemeral 127.0.0.1:1/pi-roam/ai-ephemeral:local`. The companion does not provision templates, download images, configure network access, or install dependencies. The same local prerequisites apply to a run requested from Roam.

The console also supports `run ALIAS`, `stop ALIAS` and `pull ALIAS` for the modes that expose them. It shows the reviewed plan and requires a local confirmation before executing. The Roam broker calls the same typed plan and execute methods behind its owner approval. The VM name is isolated from baseline templates and ordinary plugin project names. Remove or change a profile only after its guest is stopped. Profile differences and interrupted first boot can require local inspection. The companion has no automatic retry or VM removal.

New AI Vault versions refuse project paths that overlap their encrypted volume or internal state. Copy profiles briefly materialize reviewed source text in an owner-only folder under the private companion configuration outside the Vault. The scratch folder is removed when the action returns. An interrupted process can leave it in place; inspect it locally before retrying. The guest's writable throwaway copy, persistent baseline and reviewed exports stay on the encrypted volume. A legacy project bound to the prior path remains available for stop or repair, and its copy is preserved. Choose a new named VM for a new binding, or recover the old workspace locally before changing its enrollment.

Profile actions use private default activity settings. They do not inherit activity disable or retention settings from the user's standalone AI Vault configuration. Upgrade the separately pinned Git fingerprint helper only after verifying the matching upstream checkout and reviewing the local profile configuration.

After a staged export, use `python3 -I -B profiles/configure_profiles.py review ALIAS REVIEW_ID` to verify the upstream receipt for persistent Linux and macOS copy modes and print the private files directory. Throwaway copies have a companion receipt that locks the baseline and staged file hashes. After inspecting the files locally, an owner can choose to apply a throwaway review to a separate, disposable directory that exactly matches the baseline.

```sh
python3 -I -B profiles/configure_profiles.py apply ALIAS REVIEW_ID --destination "$DISPOSABLE_COPY"
```

Read the added, modified and omitted files, then type the exact confirmation shown in your terminal. The companion verifies the plan again and atomically swaps in the reviewed text tree. The old destination remains next to it as a backup. Guest omissions leave destination files in place. Use an idle copy. Original project paths, links, protected folders and changed destinations are refused. This workflow does not preserve filesystem metadata in the new tree.

## Shared and second Linux VMs

Use `--vm-name NAME` to give an owner-enrolled Linux profile its own VM. Two aliases can use the same source with different names. They get independent guest disks, even when they run the same command.

```sh
python3 -I -B profiles/configure_profiles.py enroll review linux-copy \
  --vm-name review --source "$REVIEWED_PROJECT" --command /usr/bin/make test
python3 -I -B profiles/configure_profiles.py enroll test linux-copy \
  --vm-name test --source "$REVIEWED_PROJECT" --command /usr/bin/make test
```

Use `--shared-vm NAME` instead to enroll more than one alias for the same project and access mode. Roam passes `--shared` and an explicit name to AI Vault. Each alias keeps its own command and credential approval. The guest disk is shared, so accepted changes and other guest state persist between sessions. A stop from any of these aliases stops the same guest.

The owner chooses labels of at most 13 lowercase characters, digits or hyphens, starting with a letter. Actual names use separate `roamname-` and `roamshare-` prefixes. These workflows do not use or repurpose Roman’s unqualified `vault` instance. A shared guest is bound to one project directory and one access mode. A different source, a replaced directory, a mode change or a foreign VM is refused. For another project enroll another guest. Each Linux copy starts from its original reviewed host baseline. Guest changes are exported by an explicit pull and verified locally.

Tests cover name collisions, shared source and disk bindings, separate clones, staged copy pull and the pinned upstream shell argument path. Run `python3 -I -B profiles/test_shared_profiles.py` for the isolated fixture suite. The shared and second VM paths have no additional live guest trial.

## Recover a broken Linux profile

A persistent Linux profile can repair a VM when Lima reports it as Broken. The owner can use **Repair broken VM** in Roam or run:

```sh
python3 -I -B profiles/configure_profiles.py repair ALIAS
```

Review the exact VM name and approve it. AI Vault force-stops that one VM. Unsaved work may be lost. The VM disk is retained and Roam verifies the stopped state and original disk afterward. Start the VM separately when ready. A repair from one shared alias affects that alias group's VM.

Repair refuses missing or foreign VMs, a replacement disk, changed Lima configuration or rules, unrecognized scope, and an approval whose guest state changed before use. It does not run project code or start a credential proxy. `python3 -I -B profiles/test_profile_repair.py` covers the recovery boundary. With `AI_VAULT_TEST_UPSTREAM` set to the pinned checkout, it also runs AI Vault's actual repair shell function against a fake Lima command. No live guest recovery was tested.

## Larger approved public Linux projects

An ordinary profile can enroll up to 256 reviewed files. Linux copy profiles can use the primary plugin's larger backend limits only when a prior owner-approved public project in the same private config has the exact same source path and manifest. Add `--public-project ENROLLED_ALIAS` before `--command`. The profile checks that manifest again on each run and pull. This opt-in does not enable a network connection or a model provider for the profile.

```sh
python3 -I -B profiles/configure_profiles.py enroll nx-review linux-copy \
  --vm-name nx-review --public-project netgraph --source "$APPROVED_NETWORKX" \
  --command /usr/bin/python3 -I -B tests/test_project.py
```

The approved tree can use up to 4,096 files, 16 MiB total and 1 MiB per file while retaining the backend's path, link and text checks. The staged pull uses those same bounds for the changed snapshot. Roam shows the prior manifest digest and a sample of its paths. A changed or revoked enrollment requires a fresh owner-approved project and profile. This exception does not apply to live mounts or throwaway profiles.

## Credential proxy

Add `--ai-providers` before `--command` during local enrollment to allow the guest command to use AI Vault’s built-in model providers. The option exposes all upstream providers with keys configured in the host account’s macOS Keychain. Requests may transfer project data and incur charges. AI Vault’s route rules apply to the proxy.

Persistent Linux and macOS profiles also accept repeated `--service NAME` and one `--github OWNER/REPO`. They support these scopes alone or paired with built-in AI providers. GitHub uses Roman’s read-only repository routes. A custom service uses its configured HTTPS endpoint and route list. The companion shows these destinations and routes in the owner review, pins the enrolled rules and supplies a private copy of the selected rules to upstream for that run. Edit the local enrollment through a new profile if a selected rule changes.

Store service keys in the Mac’s Keychain using AI Vault, or locally enroll an allowlisted password-manager command from the pinned AI Vault guide. Use `op read op://Vault/Item/field`, `pass-cli item view pass://Vault/Item/field`, or the upstream KeePassXC password-field form. Each selected manager needs a separate `--manager-pin NAME=SHA256` using the expected digest of its installed native executable. Rule changes and binary replacements require fresh local enrollment. The owner review names the credential source and its destination routes. Commands, database paths, field references and keys stay out of Roam. KeePassXC runs only from the owner terminal so it can ask to unlock the database. Roam receives no credentials. The guest receives a temporary token and endpoint variables. The guest preflight declines to invoke the configured command if requested capabilities are absent. Provider-only launch requires at least one built-in provider capability. A throwaway profile supports built-in AI providers only, matching the pinned `ai-tmp` interface.

```sh
python3 -I -B profiles/configure_profiles.py enroll scoped-mac macos \
  --source "$REVIEWED_PROJECT" --ai-providers --service docs \
  --github example/project --command /usr/bin/make test
```

Only approve a command whose destination, methods and project match your intent. Write endpoints may modify external data. General guest network access remains outside the proxy. The upstream process arguments may expose the temporary capability token to other users of a shared Mac while the command runs.

## Evidence

Fixture tests check the plan boundary, upstream arguments, source and VM identity, stale approvals, unavailable container policy, proxy scope, and missing-capability refusals. Set `AI_VAULT_TEST_UPSTREAM` to the pinned checkout when running `python3 -I -B profiles/test_profiles.py` to include the real upstream service parser with temporary rules. That check does not contact Keychain or a provider. The Linux live profile passed a separate native Roam trial with a synthetic script, one writable directory and no proxy. The experiment ended with the VM stopped and its test mount removed. Run `python3 -I -B profiles/test_linux_parity.py` to verify password-manager constraints and local no-deletion apply. Supplying the pinned checkout via `AI_VAULT_TEST_UPSTREAM` and a trusted rsync via `AI_VAULT_TEST_RSYNC` also exercises the actual upstream throwaway function and parser project with a mocked Container CLI. A real Apple Container 1.8.0 trial built the upstream image and ran empty, copy and writable-folder profiles. The actual parser ran on Linux ARM64 and improved from 2/4 to 4/4 tests. The original project remained unchanged, the writable fixture gained the expected file, upstream recorded all three sessions, and no throwaway container remained. The staged copy also passed 4/4 tests after a verified atomic apply to a separate disposable directory. The native Roam control path and the host credential integrations have separate evidence. Live requests through password managers and macOS guest use remain unverified. [Apple Container trial results](apple-observed.json)
