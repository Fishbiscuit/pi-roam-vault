# Privacy and trust boundaries

Use the alpha on a dedicated test Mac with disposable public code. It has not had an independent security audit.

## Compatibility

The Linux integration targets [AI Vault 5bbe9b09](https://github.com/0xStorm1337/ai-vault/tree/5bbe9b09e6bbcea45faf7affc585363cfd44cf44). [Changes since the previous pin](https://github.com/0xStorm1337/ai-vault/compare/654123fc6d7721b0ea89dc473821a88facbb0460...5bbe9b09e6bbcea45faf7affc585363cfd44cf44) cover host directories, copy exclusions, staged transfers, Git metadata, the proxy and activity handling. The plugin verifies [core files](upstream.json) and, when enabled, [desktop files](desktop.json). Pin checks cover selected files. Trust the rest of the Mac installation separately.

The newer guard rejects projects under the encrypted volume. The broker checks the real project against upstream policy and keeps its reviewed baseline encrypted. During initial copy and pull it reconstructs only that baseline in a private temporary directory in the Mac configuration. The guest has no mount to that directory. The broker removes it on normal completion or handled failure. An abrupt interruption can leave a plaintext copy behind. A leftover directory blocks reuse. Inspect it locally with the guest and all operations stopped. Never substitute a symlink or change an old VM's copy marker.

The Roam integration uses separate activity preferences in its private configuration. Copy jobs require recording, with automatic deletion off. Keep this in mind if you disable logging in the standalone AI Vault dashboard. The upstream app outside Roam follows its own settings. See [Roman’s security policy](https://github.com/0xStorm1337/ai-vault/blob/5bbe9b09e6bbcea45faf7affc585363cfd44cf44/SECURITY.md) for upstream limits.

## What can read or change data

| Component | Boundary |
| --- | --- |
| Mac and Roam | The server, plugin, other trusted server plugins, system tools and AI Vault run with host privileges. Anyone controlling them can bypass plugin checks. Keep owner links, private configuration, logs, Keychain and relay registration private. |
| Copy mode | The guest gets an approved project copy. No Mac directories are mounted in that mode. Review every included file before copying. An approved agent task can read the project, edit its working copy and run guest commands without asking for each tool call. |
| Session and review | The owner grants a session and approves work. The broker checks the machine, boot, session, task and review state. A rejected or stopped target should refuse work. It has no automatic host-shell substitute. Revoke access after use. |
| Model connection | Native chat routes inside Roam. For an online turn, a separate loopback relay on the Mac uses a signed-in client. Prompts, source excerpts and tool output can reach OpenAI. The login stays on the Mac. A relay capability grants temporary access and must also be treated as sensitive. Other provider routes use separate upstream proxy controls. |
| Storage | Encryption protects the dedicated volume when locked. While attached it is readable with appropriate Mac permissions. Roam history, original files, application logs, exported copies and backups can exist outside it. Use AI Vault's local controls for disk unlock and credential setup. |
| Changes | Adoption changes the guest. Staging writes a reviewed snapshot separately. Applying to a Mac folder requires another local confirmation. Review source, tests and generated output before running anything on the Mac. A passing test can still be malicious or incomplete. |

The offline test path and an approved networked agent job have different network permissions. A VM does not establish that every route out is blocked. The guest can lie about results. Host compromise, VM escapes, hostile concurrent changes and every possible network path have not been ruled out.

[Writable mounts, temporary machines](profiles/README.md) and [interactive terminals](TERMINAL.md) have separate permissions. A writable mount can change the Mac immediately and bypass review. Do not enable it for the copy-mode trial.

If anything looks wrong, stop the relay, revoke access and stop the guest. Keep suspect exports separate. Rotate any exposed credential with its provider. Avoid posting owner links, logs, prompts, private paths or real credentials in a public issue.
