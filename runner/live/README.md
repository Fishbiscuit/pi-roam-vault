# Native chat in Pi Roam

Use the installed **Vault Local** provider and **Pi in Vault · Native** model. Routing for Connect, Test, Result and requests for agent work happens inside the Roam worker. The worker never starts an HTTP chat server. Only the dedicated AI Vault machine at /workspace receives a project request. The owner must grant the session and separately approve coding tasks in the machine settings.

## ChatGPT relay for public projects

Use the relay only for a publicly available MIT- or BSD-licensed project enrolled by the Mac owner. The plugin’s enrollment and owner approval bind the project for the guest. The relay accepts approved conversation text and guest tool results, which go to the owner’s signed-in ChatGPT model. Leave credentials, private source, personal files and proprietary prompts out of the project and its tool output.

Start the relay on the Mac with the private configuration path printed during enrollment.

```sh
node runner/live/codex-relay.mjs --registry "$VAULT_CONFIG/relay.json" --model gpt-6-luna
```

For direct command-line invocation the default is 12 model decisions and 10 minutes. For a larger change, the owner can use `--request-limit 24 --ttl 900`. The upper bounds are 64 decisions and less than an hour. Each request may carry up to 768 KiB of parsed text history and function schemas. Use targeted reads and concise build output. The agent’s own turn deadline still applies. A loopback-only listener creates one private registry and removes it on shutdown. Stop it with Ctrl-C when the approved work is done.

The relay requires the experimental Codex app-server protocol with isolated dynamic tools. Tested with the bundled codex-cli 0.180.0-alpha.5.1. Each new user turn opens an ephemeral thread. Before sending the conversation the relay verifies that Codex confirmed isolation, the expected model, no inherited instruction sources, read-only local access with networking disabled in that policy, and no approval escalation. The Mac still connects to OpenAI. Unsupported clients fail closed.

The relay registers the guest client’s allowed functions with their argument schemas. The relay keeps a single Codex turn open while Pi executes each requested tool in Ubuntu. Before resuming the turn, it checks the prior history, tool schemas, call ID, function name and arguments. The tool output is supplied by the guest and remains untrusted. A final answer ends the loop. No follow-up instruction, corrective retry or host execution fallback is added by the relay. Pi and the upstream transport may retry transient transport errors. The local app server and signed-in Mac account remain trusted. Dynamic tool isolation is a client configuration check, not a security audit of Codex or the guest.

## OpenCode Responses client

Start with `--client opencode`. Point the guest’s native OpenAI **Responses** provider to the assigned AI Vault reverse tunnel. Use its temporary capability as authentication and set the provider to `store: false` so conversation history travels inline. Disable tools outside the approved project. The relay offers its supported coding functions and omits OpenCode’s web, subagent, skill and other unrelated functions. It refuses upstream-stored history references and binary input.

The relay handles bounded OpenCode tool schema variants, including local JSON Schema references and alternatives for patch operations. It omits the generic execute tool. Explicit title-generation requests receive a fixed local title and have a separate cap of 12 responses per relay. Other requests without tools are refused.

The OpenCode route has loopback protocol coverage. A full native OpenCode test also needs the actual guest executable and Responses provider configuration.

## Offline checks

```sh
node runner/live/test.mjs "$LOCAL_PI_1_10_PACKAGE"
node runner/live/test-opencode.mjs
node runner/live/test-isolated.mjs
node runner/live/test-hardening.mjs
```

The Pi check runs its actual CLI through a local fixture, including one built-in bash action. The OpenCode-shaped fixture checks typed tool arguments and streaming event order. Neither check signs in or makes a live model request.
