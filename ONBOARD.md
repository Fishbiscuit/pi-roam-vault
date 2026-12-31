# Set up a Linux Vault in Pi Roam

Use the wizard from this plugin directory on the Apple Silicon Mac that runs Pi Roam. It checks the installed tools, pinned AI Vault checkout, attached encrypted image, stopped Linux template and optional guest Pi payload. The checkout, the image and the Pi package should come from sources you trust.

## Before you start

This is an experimental folder plugin for a dedicated test installation. For a quick look, [replay the two changes locally](README.md#replay-the-networkx-trial) instead. The replay needs no Vault setup.

* Use Apple Silicon, macOS 26+, native Python 3.9+, Lima 2.3+, rsync 3.5.2+, jq and zsh. For NetworkX, use Python 3.11+ on both systems. Apple Container is optional.
* Install Pi Roam 1.10.0 with its Mac command-line tools and Pi coding agent 1.10.0. The setup check looks in the default Mac Pi installation. The guest requires the official Linux ARM64 Node 22.24.0 tar.xz. The provisioner checks the archive and executable hashes.
* Set up a dedicated encrypted test volume with [AI Vault](https://github.com/0xStorm1337/ai-vault). Review [the privacy limits](SECURITY.md) first. This plugin checks files from [revision 5bbe9b09](https://github.com/0xStorm1337/ai-vault/tree/5bbe9b09e6bbcea45faf7affc585363cfd44cf44). Avoid changing an existing Vault or bypassing a mismatch.
* Live ChatGPT runs require a compatible signed-in Mac client and a supported model. They send content to OpenAI and can use account quota. The offline sample uses a scripted model.
* Work from a trusted local checkout of this plugin. Keep its directory, the source project, the Roam instance and the private configuration separate. Use absolute paths with no symlinks.

Choose **one** enrollment below. For the video project go to [NetworkX](#enroll-a-larger-public-project) after checking readiness. Then follow [the native install](#install-in-a-separate-pi-roam-instance).

## Upgrading from the earlier alpha

1. Finish pending work, review any exports and stop the earlier guest and relay. Remove the old folder plugin from its instance. Keep its configuration, encrypted image and reviews intact.
2. Prepare a separate checkout of the pinned AI Vault revision. For example, with Git from a trusted parent directory

```sh
git clone --no-checkout https://github.com/0xStorm1337/ai-vault.git ai-vault-tested
git -C ai-vault-tested checkout --detach 5bbe9b09e6bbcea45faf7affc585363cfd44cf44
export VAULT_CHECKOUT="$PWD/ai-vault-tested"
```

3. Return to the new plugin directory. Choose a fresh private configuration, Pi directory and project alias. Enroll a clean export of the version you want to continue from. Install the new plugin, create a new machine and reapprove the session. Re-enroll any optional profiles separately.
4. The upstream directory guard now rejects the old in-volume source path. This build refuses to rebind earlier copies or rewrite their receipts. Do not edit hashes, VM markers or bindings to force a migration. The offline demo works with no guest.

## Check readiness

Set the following variables to your local absolute paths. `VAULT_CHECKOUT` selects the AI Vault checkout. `VAULT_LIMA` and `VAULT_RSYNC` select the installed executable files. If you omit those flags, the wizard uses the tools on your Terminal path.

```sh
python3 -I -B onboard.py check \
  --upstream "$VAULT_CHECKOUT" --lima "$VAULT_LIMA" --rsync "$VAULT_RSYNC"
```

The default encrypted image is `~/.ai-vault.sparsebundle`, mounted at `/Volumes/AIVault`. Use `--bundle` and `--volume` to check another dedicated Vault. If the volume is locked or the stopped Linux ARM64 `vault-base` is missing, open AI Vault on the Mac to prepare it. Approval prompts and passphrases belong in the local Mac dialog.

The optional Apple Container check inspects the running service and exact cached tag used by the throwaway profile. After AI Vault prepares the image, tag it locally with Apple Container 1.8.0.

```sh
container image tag ai-ephemeral 127.0.0.1:1/pi-roam/ai-ephemeral:local
```

The fixed loopback reference keeps a missing image from triggering a pull from a public registry. [Optional profiles](profiles/README.md)

## Create the first Linux template

On the server Mac, attach a dedicated, newly encrypted sparsebundle using AI Vault. Set `VAULT_VOLUME` to its mount under /Volumes and `VAULT_BUNDLE` to the matching sparsebundle path. The first-time setup command refuses a pre-existing base or other machines. It requires Apple Rosetta and downloads Ubuntu and development tools through the pinned upstream setup.

```sh
python3 -I -B backend/bootstrap.py --check \
  --upstream "$VAULT_CHECKOUT" --lima "$VAULT_LIMA" \
  --volume "$VAULT_VOLUME" --bundle "$VAULT_BUNDLE"
```

Run the same command without `--check` to review the resources and type the exact creation phrase. The defaults are two processors, 4 GiB RAM and a sparse 16 GiB guest disk. The setup check requires at least 10 GiB free on the Mac. Leave additional room for project clones and other active applications. The helper keeps its dedicated home and setup diagnostics inside the encrypted image. If setup stops partway, inspect the local status and log in `.roam-bootstrap` before continuing. It will never replace an existing disk. Pass the same volume and bundle flags to each enrollment using a custom image.

## Enroll a real coding sample

Choose a new `VAULT_CONFIG` path for the private configuration and a new `VAULT_PROJECT` path under an existing disposable workspace. Set `VAULT_NODE_ARCHIVE` to the official Linux ARM64 Node 22.24.0 archive and `VAULT_PI_PACKAGE` to the actual local Pi 1.10.0 package folder. An npm installation commonly puts the package below `$(npm root -g)/@earendil-works/pi-coding-agent`.

```sh
python3 -I -B onboard.py enroll \
  --upstream "$VAULT_CHECKOUT" --lima "$VAULT_LIMA" --rsync "$VAULT_RSYNC" \
  --config "$VAULT_CONFIG" --project "$VAULT_PROJECT" --alias demo --sample \
  --node-archive "$VAULT_NODE_ARCHIVE" --pi-package "$VAULT_PI_PACKAGE"
```

Review the printed paths, alias and guest command, then type `ENROLL demo`. The sample copies Roman’s activity parser into the disposable workspace and adds the offline compatibility tests. A repeat invocation reuses an alias with matching settings. Use `--desktop-controls` to enable local native controls, or `--allow-detach` when the entire dedicated test volume belongs to this workflow.

To enroll your own reviewed project, use its existing folder and replace `--sample` with a guest test entry at the end of the command, such as `--test /usr/bin/make check`. The command is an argument list and the first executable must match the supported test tools. This enables the approved guest command workflow. The scripted Pi coding fixture is specific to Roman’s sample.

## Enroll a larger public project

Use a disposable source export you have checked for private data. Confirming `--public-project` authorizes sending prompts and tool results to OpenAI when a model job is approved. This is an owner declaration. The plugin cannot establish whether a checkout is public. It records a digest of the approved file manifest and checks it before creation and restart.

Set the configuration, Node archive and Pi package paths as described in the sample above. For the NetworkX trial, use an environment with the public NetworkX 3.6.1 wheel already installed. Choose a fresh absolute `VAULT_PROJECT` path. The generator checks the installed wheel's hashes and copies only the Python sources, license, task and test driver.

```sh
python3 -I -B demo/replay.py --prepare "$VAULT_PROJECT"
python3 -I -B onboard.py enroll \
  --upstream "$VAULT_CHECKOUT" --lima "$VAULT_LIMA" --rsync "$VAULT_RSYNC" \
  --config "$VAULT_CONFIG" --project "$VAULT_PROJECT" --alias netgraph \
  --node-archive "$VAULT_NODE_ARCHIVE" --pi-package "$VAULT_PI_PACKAGE" \
  --public-project --chatgpt-relay --model gpt-6-luna \
  --test /usr/bin/python3 -I -B tests/test_project.py
```

Inspect the printed paths and type `ENROLL netgraph` to confirm. Use a model available to your Mac account, matching the relay below. For a different public project skip the generator and put your test command last. The built-in test workflow accepts only supported executables. See [terminal access](TERMINAL.md) for other options.

## Install in a separate Pi Roam instance

The wizard prints a test harness command. Skip that command for native use. Pick a new absolute path for `VAULT_PI_DIR` and keep the same variables in each terminal. The configuration created by enrollment includes a private copy of the backend. Always start this instance with that configuration.

```sh
export PI_ROAM_VAULT_HOME="$VAULT_CONFIG"
pi-roam --dir "$VAULT_PI_DIR" start --port 0
pi-roam --dir "$VAULT_PI_DIR" plugin install "$PWD"
pi-roam --dir "$VAULT_PI_DIR" plugin list
```

1. Confirm the local source when prompted. Look for **qz.aivault** marked **on**. Open the private owner link printed at startup. Keep that link secret.
2. In Settings, enable **Vault Local** under **Global → New here → Model provider**. Add **AI Vault** under **New here → Machine**. Enter the enrolled alias, such as `netgraph`. Review the project and choose **Create and copy**.
3. When it reports **Running**, provision Pi from a second Mac terminal in the plugin directory. Use the exact command printed by enrollment. For NetworkX it is

```sh
python3 -I -B provision.py --config "$VAULT_CONFIG" --alias netgraph \
  --node-archive "$VAULT_NODE_ARCHIVE" --package "$VAULT_PI_PACKAGE"
```

4. Create a session on that machine at `/workspace`. Select **Pi in Vault · Native** under **Vault Local**. Send **Connect**. Review the session in Machines and grant access to that session only. Send **Test**. The unmodified NetworkX project should fail the eight depth cases.
5. For live NetworkX work start the [ChatGPT relay](runner/live/README.md) in another Mac terminal. Leave it open only during the task. Wait until it reports ready. Use the bundled Node executable from the printed command if Node is missing on your path.

```sh
node runner/live/codex-relay.mjs --registry "$VAULT_CONFIG/relay.json" \
  --model gpt-6-luna --request-limit 48 --ttl 1800
```

6. Send the [first prompt](demo/first.json) as plain chat text. Review and approve **Run Pi agent** in Machines. For the offline parser sample use **Run offline compatibility trial** instead and leave the relay off.
7. Send **Result** after the task completes. Inspect **Review changes** and adopt only the intended guest edits. Send **Test**. After a pass, choose **Stage snapshot** and inspect the separate export. For NetworkX repeat with the [refactor prompt](demo/second.json). Live results can vary. [Applying a snapshot](APPLY.md) is a separate local operation.

## Stop or remove the plugin

Finish or cancel any active job. Revoke session access and stop the machine in Machines. Press Control-C in the relay terminal. Lock the volume locally in AI Vault once all its machines are stopped. The optional **Lock volume** control requires an enrollment with `--allow-detach` on a dedicated volume.

To remove the plugin from the test instance, run these from the same plugin directory while Roam is running.

```sh
pi-roam --dir "$VAULT_PI_DIR" plugin remove "$PWD"
pi-roam --dir "$VAULT_PI_DIR" stop
```

Removal keeps the private configuration, chat data, disks, exports and backups. Manage these separately on the Mac.

## Optional local test harness

1. Run the printed harness command from Terminal. Open the printed owner sign-in and Settings links. Select the new AI Vault machine and approve **Create and copy**.
2. Once the machine reports **Running**, run the printed provisioning command for the sample in a second Terminal. It validates the local archive and installs the Pi payload into that VM.
3. In the harness Terminal, enter `{"tool":"bash","args":{"command":"vault files"}}`. Approve the session grant in Machines. Select **Run offline compatibility trial**, review the prompt and approve it. Review the candidate diff. Enter `{"tool":"bash","args":{"command":"vault test"}}` before staging a pull.
4. Revoke the grant and stop the machine in Machines. Lock the dedicated image locally, or use **Lock volume** if enabled and all its VMs have stopped. Enter `quit` to stop the harness and close its local tab.

To use a separate disposable Pi with the regular Pi Roam CLI, pass `--pi-dir` with that directory at enrollment. The wizard prints the manual folder-source installation command. Start that Pi with `PI_ROAM_VAULT_HOME` pointing to `VAULT_CONFIG` before you run the printed command.

## Use the ChatGPT relay for the public sample

For a provider-backed trial, add `--chatgpt-relay --model gpt-6-luna` to the sample enrollment command. You can also select `gpt-5.3-codex`. Use a fresh project and a separate alias to keep the original offline enrollment available. The wizard checks the source against the public MIT sample and prints the local relay command.

Launch the Roam harness, start the guest and run provisioning as above. Run the printed relay command in another Mac Terminal and wait for the line containing `"ready":true`. The process checks the Mac’s existing ChatGPT sign-in. It stores the short-lived relay registration in the private Vault configuration. Leave that registration in place. The command and status line contain no credentials.

Approve the session grant. In Machines, enter a public sample task such as **Fix the two failing Pi Roam compatibility tests in the activity parser and run the suite**, then review the request. Approving it sends the prompt and relevant guest tool results to OpenAI. Inspect any proposed changes, run the suite and stage only the reviewed snapshot. Press Control-C in the relay Terminal after the trial.

[Plugin guide](README.md) · [Reviewed apply](APPLY.md) · [Optional profiles](profiles/README.md)
