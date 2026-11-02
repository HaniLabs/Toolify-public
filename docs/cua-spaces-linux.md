# Linux Cua Space integration

`scripts/verify_linux_space.py` requires the caller to set
`WORKFLOW_TEST_CUA_DAEMON` to the selected Cua daemon socket and
`WORKFLOW_TEST_CUA_FIXTURE_LOG` to the fixture log path visible inside the
Space. It has no default for either value. The verifier passes them as separate
arguments, so paths containing spaces remain intact. Use paths belonging to the
test Space and its controlled fixture; the synthetic config test exercises
argument propagation without starting Cua.

Controlled Linux Space checks established native desktop interaction through Cua on a Linux runtime. This documents the tested integration path; it does not certify every Linux host or runtime. The workflow program integrates an account-owned Linux capture adapter through its API, MCP and CLI. Durable Linux tasks, protected accessibility outcomes and owner console takeover are integrated. Saved interactive Go reads and fresh validation are available through owner-declared accessibility fields; see [linux-workflows.md](linux-workflows.md). Native business APIs remain work.

## Runtime and storage

- Requirements: the adapter-supported pinned Cua CLI and embedded Driver versions, an administrator-configured authenticated Cua daemon, a registered Linux Space, and a compatible local QEMU runtime with hardware virtualization.
- Image: use a supported Linux disk image for the selected runtime. Exact image digest, guest kernel build, host package inventory and resource allocation from a particular machine are omitted.
- Sandbox: use a dedicated registered Space. Store its images, disks and private runtime state in protected operator-managed storage. Bind QEMU TCP listeners to loopback.
- Provisioning isolated test environments requires sufficient disk space; preserve existing environments and evidence, and remove only test-owned resources after their processes stop.

Other providers and image variants are outside the verification described here; check their compatibility before use.

## Lifecycle and reproduction

Use the authenticated loopback daemon configuration required by the Cua CLI; disabling it can prevent the CLI from receiving its configured environment. Check live Cua status before starting verification because saved status may be stale. A fully stopped QEMU VM may not be restartable through the CLI resume operation; a suspended VM is a different state. Do not delete or recreate retained user VM data to work around a runtime limitation.

Daemon and VM lifecycle is operator-managed; this guide does not configure a login service. Supply the private Cua home, registered Space ID and daemon socket for the target host. Reuse the intended daemon and Space rather than starting duplicates. Replace the quoted placeholders below with configured values and keep them quoted:

```sh
export CUA_HOME="<private-cua-home>"
export CUA_TELEMETRY=0
SPACE_ID="<registered-space-id>"
DAEMON_SOCKET="<daemon-socket-path>"
work/cua-cli/bin/cua sb ls --daemon "$DAEMON_SOCKET" --json
work/cua-cli/bin/cua doctor "$SPACE_ID" \
  --effects virtual --only driver,screenshot,windows,input,a11y \
  --timeout 180 --daemon "$DAEMON_SOCKET" --json
```

For a fresh setup, follow the Cua CLI's documented daemon and VM creation flow with the selected host's private paths and resource settings. Choose a supported Linux image and suitable VM limits, and register a Space name for that environment. These values depend on the operator's configuration and are not reproduced here.

One controlled invocation did not return useful output for `do` actions through the daemon route. The verified fixture interaction used the embedded route with the configured Cua sandbox state directory and the already running daemon-managed VM; it did not create another VM. Select the configured Space with `cua do switch`, obtain `cua do a11y tree`, and use the returned snapshot and element IDs. Snapshot IDs are run-specific.

## Verified evidence and limits

The selected native-check group passed. It covered native window enumeration/movement, screenshot geometry and fixture pixels, click/scroll/drag receipts, typing with Backspace, accessibility tree discovery and a native Submit-button action. Some checks were skipped for runtime providers or capabilities absent from the selected setup. This is not every possible doctor check. Host-specific reports and exact pass/skip counts are omitted.

A separate controlled form interaction started the image's GTK fixture through Cua, read its accessibility tree, set Name to `Workflow VM verified`, obtained a fresh tree, then pressed the observed Submit button. The fixture's event log records the submitted value, and the result image shows the value and submitted state. Evidence is retained in private verification reports.

The fixture is a controlled native application. These results do not establish production application behavior, generic authentication, Keyvault integration, fresh-input Go equivalence, macOS access, or Windows support.

## Product capture adapter

Run the service with absolute `--spaces-cua`, `--spaces-home` and `--spaces-state` paths selected for the target host. The adapter uses a dedicated Cua MCP connection with an explicit sandbox on every request; it does not change the CLI's shared current-target selection. Before admission, Cua doctor must attest the adapter-supported embedded Driver, MCP must report the supported CLI version, and the configured local QEMU Space must be running.

Create an immutable environment through `environment.put`:

```json
{"id":"linux-desktop","kind":"linux-space","space":{"name":"<registered-space-id>","window_title":"CUA Fixture Form"}}
```

Replace the JSON placeholder with the registered Space ID configured for the
target host before submitting the environment.

Map one account to it with `account.put`. The entire Space belongs to one environment in this service: duplicate Space configurations are refused even when window titles differ. A cross-process file lease under the canonical Cua home prevents concurrent coordinator captures of the same Space. This lease does not prevent a human or unrelated Cua client from acting. The owner must supply a dedicated Space and an already open, uniquely titled native application window. Authentication is not established by this mapping.

`capture.start` binds the selected window ID, guest PID, Linux boot UUID and `/proc` process start ticks. Every observation/action rechecks process and window identity. The only agent-visible tools are:

- `desktop_snapshot`: no arguments; returns a bounded accessibility tree with snapshot/node IDs, plus protected JSON and full-Space PNG artifact references. Truncated or oversized trees are refused. UI and pixels are sequential observations, not an atomic frame.
- `desktop_act`: `snapshot_id`, `ref`, `action` (`press`, `focus`, `set_value`) and optional `value` (at most 4096 bytes). Refs must appear in the current snapshot and become unusable after an attempted action. Runtime, Space, window and process overrides are refused.

Captures have a 100-action and 30-minute lifetime bound. Read-only identity probes are fixed coordinator commands through Cua; arbitrary shell, file, launch and clipboard tools are not exposed by the product. Native text arguments, UI names/values and screenshots are encrypted at rest. Ordinary evidence search returns metadata and provenance; `evidence.artifact` is a separate grant. The capture-action grant permits reading the returned native UI. Full-Space screenshots can include other windows and are attributed to the Space, not falsely to the bound app process.

Normal stop, account disconnect and service shutdown drain the owned MCP connection and release its lease, while preserving the pre-existing app and VM. Interrupted service processes retain a cleanup/outcome fence rather than assuming the last native action completed. Owner-only Linux cleanup verification is available for tracked macOS MCP clients; it preserves interruption history and never replays actions (linux-recovery.md). Native task actions use this same binding and a separate paused-owner budget. Authentication handoff fails explicitly. Saved interactive reads require desktop_policy and use a dedicated Linux execution path; they do not fall through to browser logic.

## Product verification

Run `work/venv/bin/python scripts/verify_linux_space.py` after building `work/workflow-spaces`, with the image's form fixture open, the configured Space available, and `WORKFLOW_TEST_SPACE` set to its registered Space ID. The private verification service exercises API capture, a delegated Cua edit and submit, the app's independent submit event, encrypted JSON/PNG retrieval, ordinary-query redaction, cross-account and target-override refusal, stale snapshot refusal, API/MCP/CLI reads, graceful service restart, account disconnect/draining and reconnect with app-state preservation. It then runs the Cua/browser brokered-Go regression against fresh cases.

Reports: `outputs/linux-space-product-checks.json`, `outputs/linux-space-product.png`, `outputs/linux-space-browser-regression.json`, `outputs/linux-space-tests.txt` and `outputs/linux-space-vet.txt`. Full race tests and vet passed. The completed controlled-native capture was exported against the verifier's private service; pinned Cua Bench saved and reloaded event rows and images. These observations do not prove saved Linux Go execution. Host-run counts are omitted.


## Durable Linux discovery tasks

`task.create` accepts a natural-language assignment with an explicit native observation contract, for example:

```json
{"description":"Set the native Name field to the requested value.","expected":{"desktop_ui":{"window_title":"CUA Fixture Form","nodes":[{"name":"Name","role":"text_field","value":"ready"}]}},"max_actions":20}
```

The configured window title must match. Each of 1..16 predicates requires an exact nonempty name and role; optional `value` matches exactly, including an explicitly empty string. Duplicate name/role selectors are refused. The protected Cua tree must contain exactly one node per selector with finite positive-area accessibility bounds; two matching selectors are ambiguous even if only one has the expected value. This verifies accessibility state, not screen occlusion, visual appearance or an application's business transaction.

`task.start` acquires the same native capture lease. `task.action` shares the task's action budget, including direct `capture.action` calls. Takeover waits for any action to settle and pauses mutations; owner `task.operator_action` uses a separate 100-action budget. The console shows protected Space pixels and observed buttons, checkboxes and text fields. Continue re-observes the same bound window/process through Cua before resuming. It does not verify authentication.

Completion requires an explicit artifact grant, the task's latest successful snapshot, and its encrypted UI artifact linked to the same action, account, environment, window, guest boot and PID. The observation must be at most 30 seconds old, and later coordinator actions invalidate it. The service serializes this check with actions before marking the task completing and draining capture. External humans or Cua clients remain outside the coordinator lease; this is not an atomic lock on external application changes. Expected predicates are inspectable task inputs, so they should not contain secrets.

Cancel and disconnect drain owned connections and preserve the app/VM. Cancellation waits even when a background worker already owns cleanup, including repeated cancel requests; request timeout reports that waiting did not finish. Completed task state and outcome references survive service restart. An abrupt process loss remains visibly interrupted with an unresolved native cleanup/outcome fence; the owner can verify tracked host-client cleanup as documented in linux-recovery.md; automatic action recovery is still work.

Set `WORKFLOW_TEST_SPACE` to the registered Space ID before running
`work/venv/bin/python scripts/verify_linux_tasks.py`; the verifier has no
host-specific default. It runs a private service and the compiled
`work/verify-linux-console` Cua browser verifier. The controlled console flow
loaded the Linux desktop, edited the native Name value, refreshed the
observation and continued the same task. The test rejected wrong/stale outcomes,
paused agent and direct-capture mutations, delegated operator control and
completion without artifact permission; verified completion, action budgets,
cancellation and persisted API/MCP/CLI state; and passed the browser/Go regression
with fresh cases. Reports are `outputs/linux-task-checks.json`,
`outputs/linux-task-console.png`, `outputs/linux-task-browser-regression.json`,
`outputs/linux-task-tests.txt` and `outputs/linux-task-vet.txt`.

## Runtime availability

Space state can change between checks; query Cua before relying on availability. The product's `space.check` diagnostic reports the live runtime observation for an existing environment. Historical verification does not establish current guest availability. See [space-readiness.md](space-readiness.md).
