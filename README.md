# AI Vault

**Pi Roam Vault** · Give Pi a copy of one project in an encrypted Ubuntu VM. Review what comes back to your Mac.

This independent alpha makes [Roman Storm’s AI Vault](https://github.com/0xStorm1337/ai-vault) a selectable machine in [Pi Roam](https://pi.dev/). In copy mode the guest has **zero Mac folders mounted**. The owner chooses the files, grants a session access, approves the coding task and reviews the diff. The original stays put until you explicitly apply a change.

[**Watch the 21-second demo**](https://raw.githubusercontent.com/Fishbiscuit/pi-roam-vault/main/media/pi-roam-vault.mp4) · [Replay the patches offline](#replay-the-networkx-trial) · [Install on a test Mac](ONBOARD.md) · [What passed](TESTING.md) · [Privacy limits](SECURITY.md)

[![Pi Roam Vault. A Mac sends a project copy to an Ubuntu VM. Pi runs the tests. The owner reviews the change.](media/overview.png)](https://raw.githubusercontent.com/Fishbiscuit/pi-roam-vault/main/media/pi-roam-vault.mp4)

## What you can do

| Task | How to use it |
| --- | --- |
| Try a dependency change | Copy a reviewed source export, ask Pi to make the change and run your enrolled tests. Discard the proposal if it breaks something. |
| Review an agent’s refactor | Compare the diff before updating the VM. Run **Test** on the new revision. Stage a snapshot, then [apply it to a separate Mac copy](APPLY.md). |
| Reproduce a bug | Run the project’s test command in Ubuntu with external networking disabled. The test path works with the model relay off. |
| Resume a project | Reopen the retained guest, grant fresh access and inspect activity, blocked operations and resource use in the owner panel. |

**What comes from AI Vault** · Encrypted storage, Linux guests, the host credential proxy and copy/pull primitives.

**What the plugin adds** · A native machine and local chat provider, session permissions, a guest Pi runner, owner review inside Roam and a test gate before export. There’s no separate HTTP server for chat. The optional ChatGPT connection uses a different, temporary authenticated relay on the Mac.

## Replay the NetworkX trial

The first two tasks used Pi inside Ubuntu on a 583-file copy of NetworkX 3.6.1. Pi added a depth limit to two graph searches, then refactored them into one shared helper. Only [dag.py](demo/02-refactor.patch) changed. All **341 focused checks** passed in the guest, on the separate Mac export and again after restarting Ubuntu.

With the updated AI Vault backend, Pi optimized the same graph searches on a fresh Ubuntu machine. Nodes at the depth limit still appear in the results but no longer enter the work queue. Roam ran the 341 checks again. A separate verifier passed 16 queue checks across four graph types. See [the new patch](demo/03-queue.patch) and [how the three tasks were tested](TESTING.md).

With Python 3.11+, the NetworkX 3.6.1 wheel installed and the system `patch` tool available, run this from the repository root.

```sh
python3 -I -B demo/replay.py
```

The replay checks the installed wheel, creates a temporary copy, applies three recorded patches and runs the tests at all four revisions. Expect **0/8 → 8/8 → 8/8 → 8/8** on the new cases. It needs no model, account, VM or network. It reproduces the code results only. The [video](https://raw.githubusercontent.com/Fishbiscuit/pi-roam-vault/main/media/pi-roam-vault.mp4) is an animated explanation of the earlier depth-limit trial.

## Use it in Roam

1. Follow [setup](ONBOARD.md) to enroll a clean, public text project on an Apple Silicon test Mac running macOS 26+ and Pi Roam 1.10.0.
2. Select **AI Vault** and `/workspace` for the session. Choose **Pi in Vault · Native** under **Vault Local**. Send **Connect** and approve the matching session in the machine panel.
3. Describe the task in chat. Review **Run Pi agent** on the machine. Send **Result** when it finishes.
4. Choose **Review changes** to inspect the proposal. Adoption updates the guest only. Send **Test**. After a pass, choose **Stage snapshot** and review the export.
5. Revoke access, stop the guest and lock the dedicated volume. See [rollback](ONBOARD.md#stop-or-remove-the-plugin).

## Before you try it

Use disposable public code only. The plugin runs with the Mac user’s privileges. Live model turns can run guest commands and send prompts, code and tool output to the provider. Chat history and exports can remain on the Mac outside the encrypted image. Optional writable [profiles](profiles/README.md) expose a real folder and have different risks.

Version **0.10.2-alpha.1** targets [AI Vault 5bbe9b09](https://github.com/0xStorm1337/ai-vault/tree/5bbe9b09e6bbcea45faf7affc585363cfd44cf44). It uses the updated host directory guard, copy exclusions, staging checks, proxy and activity parser. If you ran the earlier alpha, [create a fresh enrollment](ONBOARD.md#upgrading-from-the-earlier-alpha). Previous guests and receipts stay bound to their original project. See [privacy and compatibility](SECURITY.md).

Copy mode supports up to 4,096 UTF-8 files, 1 MiB per file, 16 MiB total and a 120,000-byte proposal. Additions and edits are supported. Deletions, hidden files, links, binaries and large repositories are outside this workflow.

[Guest Pi](runner/README.md) · [Model relay](runner/live/README.md) · [Terminal and OpenCode](TERMINAL.md) · [Upstream MIT notice](AI-VAULT-LICENSE) · [NetworkX BSD notice](demo/LICENSE)

The AI Vault MIT and NetworkX BSD notices cover their respective upstream materials. No separate license is granted here for the original plugin code.
