# Interactive Linux terminal

Open a Bash shell or OpenCode in a temporary copy of a project inside its running Ubuntu VM. The terminal uses the project’s current guest files as its starting point. Changes to the copy go through a separate owner review.

The standalone `provision_opencode.py` helper is restricted to a disposable test fixture. Standard enrollments need an existing guest installation of OpenCode.

## Before opening a terminal

For API-key access on a standard Linux base, `--agent provider --ai-providers --provider NAME --model MODEL` selects the upstream Keychain-backed proxy for OpenCode. Review the chosen model before starting. The shell remains offline. OpenCode can use the guest network, including the short-lived proxy capability. Processes in the same guest might reuse that capability. This route is tested with synthetic credentials only. The live model test used the ChatGPT relay instead.

- Enroll the project with `--command offline` or `--command network` before `--test`. The default, `--command off`, hides the terminal. A shell always runs with loopback networking only, including on a network-enabled project.
- OpenCode needs a trusted Linux ARM64 executable at `/usr/local/bin/opencode` in the guest. It must resolve to an executable under `/usr/local/bin` or `/usr/local/lib`. The executable and its directories must be root-owned and protected from group or other users writing to them. The broker also accepts the known npm locations under /usr/lib/node_modules and /opt/node-v22.24.0-linux-arm64/lib/node_modules. The stock ARM64 package links its launcher to the native binary. Both names must identify the same file in the expected protected package directories.
- Without an enrolled provider or relay, OpenCode opens offline with providers disabled. To use a model, enroll a public project for the ChatGPT relay, start the owner’s relay on the Mac with [`--client opencode`](runner/live/README.md), and wait for its ready message. OpenCode uses the enrolled model through that relay. Read the launch review before proceeding. Guest processes can make network requests in this mode, and requests may send project data and incur model charges. See the [relay setup](ONBOARD.md#use-the-chatgpt-relay-for-the-public-sample).

## Start and finish

1. In **Machines**, open the running project as its owner. Select that machine for a Roam session, request a file from the session, then review and grant access in Machines.
2. Choose **Review shell launch** or **Review OpenCode launch**. Confirm the launch after checking the project and network settings. If a Pi conversation or work request is already open, resolve it first.
3. Select **Focus terminal input** to type. **Send Tab** sends a Tab to the guest. **Interrupt** sends Control-C. Input pauses during owner review.
4. Choose **Finish and review changes** to close the terminal and collect a candidate diff. Exiting Bash or OpenCode stops the program, then you still need to choose **Finish and review changes** to collect the candidate. **Discard terminal changes** closes the terminal and drops the unreviewed copy.
5. Open **Review changes** to adopt supported edits into the persistent guest. Run `vault test` before using **Stage snapshot**. Staging leaves the Mac source unchanged. Applying requires a separate [local review](APPLY.md).

## Limits

One terminal runs per project machine at a time. The launch is bound to the approved owner, session and guest boot. The terminal expires after 15 minutes or two minutes without dashboard requests. Keep the terminal visible and finish before the deadline to avoid losing unreviewed work. Large output or unsupported file changes can prevent a review.

Output goes to the owner’s Roam view. Keep secrets out of the terminal and its output. OpenCode uses a temporary relay capability when a relay is approved. The Mac’s sign-in stays on the Mac. The terminal displays ANSI text and ignores clipboard, link and graphic escape sequences. Revoke access or stop the VM to exit a session you no longer control.
