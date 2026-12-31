# What was tested

The trial used Pi Roam 1.10.0 on Apple Silicon, the Pi 1.10.0 coding agent in an Ubuntu ARM64 VM and a public NetworkX 3.6.1 source export. The project contained **583 files** including a task description and a focused test driver. The agent received a task in ordinary chat. It chose its tools after owner approval.

## Security update on AI Vault 5bbe9b09

The owner created a fresh machine in Pi Roam with the earlier reviewed NetworkX export, selected **Pi in Vault · Native**, granted a new session and approved [one optimization task](demo/third.json). The live model received no instructions about which tools to call. It read and edited [one file](demo/03-queue.patch). No Mac folder was mounted in the guest.

| Check | What happened |
| --- | --- |
| Agent verification | Three command attempts failed. The guest lacked pytest. Pi wrote and ran focused traversal checks instead. The trace reports no full suite result from Pi. |
| Owner review | The diff returned early at depth zero and avoided queuing nodes at the last level. The owner adopted those edits in Ubuntu. |
| Separate tests | Roam's **Test** passed 129 shortest-path cases, 204 doctest examples and 8 depth cases. A separate guest verifier also passed all 341 checks and [16 queue checks](demo/queue_checks.py) on directed, undirected, simple and multigraph inputs. |
| Reviewed pull | The staged snapshot passed the upstream receipt check. A separate Mac copy matched the reviewed guest across 583 files and passed all 341 checks. The previous export and original stayed intact. |
| Controls | Missing and wrong relay credentials returned 401. Unexpected Host and browser Origin returned 403. Chat refused a stopped target. After reboot it required a new grant and passed 341 checks again with the model relay off. The owner revoked access, stopped the guest and locked the volume. |

The upstream fixture run covered host guard sections 1–4, exclusions, pull, logs, activity, Python and shell service routing, and proxy limits. It skipped the installer, dashboard LAN probe and standalone live-VM activity script. Service fixtures used synthetic credentials. The optional desktop Terminal actions and Apple Container profile were not live-tested on this revision.

## Earlier live tasks on AI Vault 654123f

| Step | Observed result |
| --- | --- |
| Unmodified project | 129 shortest-path cases and 204 docstring examples passed. All eight new depth-limit cases failed as expected. |
| [Feature request and tool trace](demo/first.json) | Pi implemented a bounded depth option for ancestors and descendants. [One file changed](demo/01-depth.patch). All eight new cases passed. |
| [Refactor request and tool trace](demo/second.json) | Pi moved duplicated traversal into a [shared helper](demo/02-refactor.patch) and documented the parameter. The agent recovered from three tool errors, including an edit that did not match. No follow-up prompt told it which tools to use. |
| Owner review and export | The final guest and staged snapshot matched. All 583 files in the separate Mac export matched the reviewed version. The original and the earlier export were unchanged. |
| Independent checks | **341/341** passed in Ubuntu, on the Mac export and again after restarting Ubuntu with the model relay off. The total is 129 + 204 + 8. This covers a subset of NetworkX. |
| Session and relay controls | A stopped guest refused the test. Old access did not carry over. Missing and incorrect relay credentials returned 401. Unexpected Host and browser Origin returned 403. The relay was stopped and the dedicated volume detached. |

Both tasks used OpenAI through the Mac login. An earlier attempt timed out. The successful feature run preceded the switch to in-process native chat. The refactor used **Vault Local → Pi in Vault · Native** with the hardened relay. The login stayed on the Mac. The public package omits machine-specific startup and disk-unlock migration helpers. The live run used the installed build on the test Mac. Packaging checks did not repeat the paid or online model tasks.

The [21-second video](media/pi-roam-vault.mp4) animates the recorded results. The published traces omit machine identifiers, credentials and raw conversations. The [offline replay](README.md#replay-the-networkx-trial) verifies all three patches and runs the focused checks without a model or VM. It does not reproduce live routing, login or approvals.

## Plugin checks

The distribution passed **293 automated checks** across 236 Python tests, 40 Roam plugin tests and 17 isolated protocol tests. These cover roles, permissions, path and link rejection, stale approvals, replay, lifecycle and repair, staged changes, relay validation and cancellation. The additional local integrations and the 341 project checks above are counted separately.

The folder installation was also tested in a fresh Roam instance. The CLI installed the plugin, listed it as enabled and removed it. The instance was then stopped.

| Additional evidence | Scope |
| --- | --- |
| [Guest parser run](test/guest-observed.json) | Real guest tools, scripted offline model. The sample moved from two to four passing cases. |
| [Provider matrix](test/provider-matrix-observed.json) | Local TLS services, test credentials and simulated dependencies. Live accounts for every provider were not tested. |
| [Apple Container](profiles/apple-observed.json) | Separate temporary Linux profile. Different storage and permission model from the main Ubuntu trial. |

No macOS guest claim, full upstream parity claim or general isolation guarantee. See [privacy and compatibility limits](SECURITY.md).

## Run the checks

Use a Mac with the [test prerequisites](ONBOARD.md), Node on the command path, the installed Roam release, a trusted NetworkX 3.6.1 wheel in the Python environment and the system patch tool. Use absolute paths for the upstream checkout, recent rsync and local Pi coding-agent package. Set TSC_BIN to the TypeScript compiler script to include type checking.

```sh
export AI_VAULT_TEST_UPSTREAM="$VAULT_CHECKOUT"
export AI_VAULT_TEST_RSYNC="$VAULT_RSYNC"
export PI_PACKAGE="$VAULT_PI_PACKAGE"
python3 -I -B test/check.py
```

These checks use temporary files and local loopback services. They do not start a Vault VM. For the live flow, follow [native setup](ONBOARD.md#install-in-a-separate-pi-roam-instance) and review [the exact project task](demo/TRIAL.md).
