# Pi coding agent in the guest

The runner launches the installed Pi 1.10.0 coding-agent bundle with an empty per-run configuration and only the selected built-in tools. It uses Node from the guest. The broker supplies a temporary copy of an owner-selected project, then handles approvals, validation and reviewed changes.

## Offline trial

Use a fresh disposable copy of the activity parser produced by `test/real_project.py`. The fixture responds over a loopback OpenAI-compatible endpoint. Pi makes its own requests, invokes built-in bash, read and edit, and reports tool completions. The fixture supplies the requested edits and test commands. Test results and file contents come from the actual tools. The receipt checks that the test count progresses from two to three to four passing tests.

```sh
/opt/roam-pi/node /opt/roam-pi/offline.mjs /opt/roam-pi/pi-package /tmp/roam-abcdefgh/src
```

Use the actual disposable project path. The runner accepts `/workspace` or the temporary folder produced by the guest broker on Linux. The parser file changes inside that folder. The test files must remain unchanged. A completed run prints a single JSON receipt.

## Provider routing

The broker runs `provider.mjs` under AI Vault and supplies the project, provider and model on the command line and a single UTF-8 prompt over stdin. Only the loopback URL and temporary authentication capability supplied by AI Vault can configure the provider. Supported configurations are OpenAI Responses, Anthropic Messages, Gemini Generative AI, OpenRouter Chat Completions and Ollama Cloud Chat Completions. The selected model must support tool calls. Roam receives bounded summaries and tool success or failure, while tool output stays with the guest process. Configured values and token-shaped strings are filtered from the returned summary.

The guest bash tool can run project commands and access the guest network. This path requires a disposable or trusted guest and permission to use the configured upstream provider.

## Check proxy routing offline

Use a trusted Pi 1.10.0 package containing `dist/bundle/cli.js`, an empty disposable project directory and the pinned AI Vault checkout. The test starts two temporary loopback listeners and runs Pi locally. Each of the five scripts asks for a single harmless Bash command. The mock service checks that the pinned proxy replaced the temporary token with the expected dummy header. The test also checks 401 and 403 responses. No Keychain access or live account is needed.

```sh
node runner/test/provider.mjs "$PI_PACKAGE" "$DISPOSABLE_PROJECT" "$AI_VAULT_HOME"
```

See the [verification notes](../TESTING.md) for the scope of the live Ubuntu and simulated provider trials.


## Continuation and live decisions

The broker passes the runner a private transcript directory outside the copied worktree. It checks the previous session header and the expected turn. A second offline turn confirms the previous six tool results survived. Provider prompts can continue up to 32 approved turns. The standard guest network is enabled in provider mode. Temporary capabilities can be misused during a turn.

[The public-project relay](live/codex-relay.mjs) accepts only OpenAI Responses requests on loopback and checks a local bearer. A separate AI Vault proxy checks the guest capability, forwards one endpoint and substitutes the relay bearer on the Mac. The relay invokes the signed-in Codex CLI in a temporary read-only working directory with shell tools disabled. It translates one model decision at a time into a tool call or a final message. Pi owns the tools and executes them in Linux. This uses a ChatGPT session on the Mac. It does not test OpenAI API-key authentication. Never place relay.json inside a project or share it. Stop the foreground relay with Control-C.

Run the local-only transport and continuation checks with a trusted Pi package directory.

```sh
node runner/live/test.mjs "$PI_PACKAGE"
node runner/test/session.mjs "$PI_PACKAGE"
```
