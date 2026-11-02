# Android capture through the program

The local emulator adapter connects Cua Sandbox 0.9.1 to the existing capture coordinator. It is a separate platform branch of `capture.start`, `capture.action` and `capture.stop`, using the same account grants, evidence journal, exclusive environment lease, retention and audit controls. It also supports durable agent-driven Android tasks, owner control of paused tasks and protected native UI outcome verification. Saved Go execution is available for the explicitly configured Settings battery read through [application API workflows](application-runtime.md). Authentication and broader native operations remain unavailable.

## Configuration

First run `scripts/bootstrap_android.py` as described in [local setup](android-local.md). Start a freshly built service with explicit pinned runtime paths:

```sh
work/workflow serve --state work/android-demo-state \
  --android-python "$PWD/work/android/venv/bin/python" \
  --android-bridge "$PWD/integrations/android/bridge.py"
```

The owner creates an immutable environment with `kind: android-emulator` and `android_package`, then maps one account to that environment. For example, environment `device-a` can select `com.android.settings`. Browser profiles, origins, HTTP rules and CDP collector fields must be omitted. Owner-only [APK import and provisioning](android-apps.md) can select a signed base APK by exact digest with `android_apk_sha256`; arbitrary shell access is not exposed. Missing dependencies or an unavailable installed launcher fail explicitly.

Persistent AVD data lives under the service state directory at `android/<environment>/android-avd`. A second account cannot reuse the environment. The workspace host lock permits one program-owned emulator at a time, including the standalone verifier. A conflicting start fails without taking over the existing ADB server. This is a local single-host coordination boundary, not distributed device-host registration.

`capture.start` and `task.start` can take several minutes for first boot. The HTTP/CLI startup deadline is extended for those operations; other calls retain their ordinary deadline. Android launch is currently synchronous, not an asynchronous boot job.

## Supported Cua operations

| Tool | Arguments | Result |
|---|---|---|
| `android_launch` | Empty object | Launches the configured installed app's resolved activity in a new cleared task; application data is retained. |
| `android_snapshot` | Empty object | Fresh UI XML and PNG; app-only actionable refs when the configured app owns the foreground tree. System/foreign UI is diagnostic only. |
| `android_tap` | `snapshot_id`, `ref` | Cua Mobile tap at a node's observed bounds. Outcome requires another observation. |
| `android_back` | `snapshot_id` | Cua Mobile Back; consumes the current snapshot. |
| `android_battery` | Empty object; configured Settings only | Fixed read-only battery-service diagnostic stored as protected JSON; see [runtime foundation](application-runtime.md). |
| `android_logcat` | Empty object | Up to 200 retained records for the configured app's current PID, with boot/serial scope and a device clock sample. |

UI XML includes `workflow-ref` attributes for visible enabled nodes only when the foreground tree belongs to the configured application. A system dialog or another app remains visible as protected diagnostic evidence, with no snapshot ID or actionable refs. The agent reads this protected artifact to choose a ref. Raw coordinates, serials, process bindings, shell commands, text injection, root gestures and arbitrary package launches are not accepted as action arguments. Device boot identity is checked on each operation; a reboot invalidates further interaction. Continuous device-health monitoring is not implemented. A snapshot is consumed by mutation, and stale refs are rejected. As with a browser snapshot, the UI may change asynchronously between observation and input.

## Evidence and permissions

Native UI text, pixels and log text are encrypted raw artifacts. `evidence.search` returns metadata, hashes, scope and action relationships; it does not include raw XML or log messages. `evidence.artifact` requires its own explicit account grant and can return `android.ui`, `android.logcat` and PNG artifacts. Default read grants do not include it. Account A's references cannot retrieve account B's artifacts.

The collector is bounded observation on request. Its event count covers recorded actions and artifacts; storage failures increment its dropped count. It does not count the capture metadata markers. Logcat may contain retained pre-action records, omit overwritten records, and include multiline messages. The 200-record request and 2 MiB saved-artifact limit do not constitute streaming capture or complete loss accounting; Cua buffers command output before admission. Host receipt times and device clock samples remain distinct, with unmeasured mapping uncertainty. Action identifiers attribute an observation to the coordinator request, not causality inside the application.

A fresh UUID path prevents UIAutomator's null-root failure from returning a previous XML file. At most three observations are attempted. XML and PNG are sequential and are not claimed as an atomic pair. The checked transport converts nonzero ADB results into failure because Cua Mobile otherwise drops those return codes.

## Lifecycle and unavailable features

Normal stop closes the bridge input, lets Cua stop its owned emulator, waits for process exit and terminates the foreground private ADB server. Request cancellation signals the bridge to perform cleanup; a bounded process-group kill is an explicit uncertain-cleanup fallback. Account disconnect cancels and drains work through existing coordination. AVD data remains retained separately from executable credential handoffs.

Unverified cleanup fences that Android environment. Recovery from process death is reported as interrupted with unverified cleanup; the owner can use [cleanup verification](android-recovery.md) once the host is quiescent. The verification receipt preserves the original error and never resumes interrupted work. A local host lock does not prove crash durability of Android data. No USB/remote host, production account authentication, sign-in verification or generic Android saved Go workflow support is advertised as implemented. Additional emulator loopback services remain individually unidentified; the original Cua wildcard gRPC override is removed and the adapter exposes no gRPC endpoint.

Real integration check:

```sh
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/workflow-android ./cmd/workflow
work/android/venv/bin/python scripts/verify_android_service.py
```

## Native tasks and owner takeover

The external agent creates a natural-language `task.create` assignment and an immutable native outcome contract, starts it, then chooses actions from fresh protected UI observations. For example:

```json
{"android_ui":{"package":"com.android.settings","nodes":[{"text":"Battery percentage"},{"class":"android.widget.Switch","checked":true,"enabled":true}]}}
```

The package must equal the environment's configured package. Supply 1–16 predicates using exact `resource_id`, `class`, `text`, `content_description`, `checked`, `enabled` and/or `selected` attributes; every predicate needs an identifying string. Each predicate must match exactly one non-password node whose reported bounds lie inside the observed screen. Checked predicates require a checkable node. Unknown fields, ambiguous matches and wrong states fail. Narrow predicates to the intended screen and control; this contract does not infer intent from a description or prove pixel occlusion, server state or causal effects.

`task.complete` requires the latest successful, interactive `android_snapshot` action-end reference in that task's live capture, with no subsequent action. The evaluator decrypts the linked `android.ui` artifact, verifies its account/environment/run/action/current-boot bindings and matches the original contract. Completion therefore also requires `evidence.artifact` permission. Metadata-only principals cannot use completion as an oracle for protected UI values. Completion closes the owned emulator and reports cleanup uncertainty instead of claiming success when shutdown fails.

`task.takeover` waits for in-flight agent actions, pauses mutations and retains the capture. The owner may then use `task.operator_action` with the same native tool arguments. This operation cannot be delegated. The console provides **View Android screen**, **Open configured app**, **Back** and buttons derived from the protected native UI. A mutating click consumes the snapshot and reobserves afterward. System/foreign UI stays diagnostic only. This is bounded control of the configured app; it does not provide sign-in verification or arbitrary device control.

`task.continue` takes a fresh observation of the same session, requires the configured app to be available for interaction and resumes the task. Three failed recovery attempts terminate it. Agent actions obey the task's action limit even through `capture.action`; operator actions have a separate 100-operation limit per capture. Every action records `actor: agent` or `actor: operator`. Resume observation consumes an agent action. Cancellation and account disconnect use existing owned-runtime cleanup.

Reproduce the real native task check:

```sh
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/workflow-android-tasks ./cmd/workflow
work/android/venv/bin/python scripts/verify_android_tasks.py
```

To include actual Cua-driven console interaction, run the verifier with `ANDROID_TASK_UI=1`. After it prints **Console ready**, run `GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go run ./scripts/verify_android_console` in another terminal. The browser verifier privately reads that test service's owner token, uses Cua Driver for all UI actions, saves a console screenshot and signals the native verifier to continue. Reports go to `outputs/android-task-checks.json` and screenshots to `outputs/android-task-*.png`. These are controlled Android Settings checks, not production provider validation.

Opt-in `android_logcat_stream: true` adds the [live main-process collector](android-stream.md). It runs alongside Cua actions, retains protected messages and sampled process/boot attribution, and drains before device shutdown. Leave it omitted for the existing explicit-snapshot behavior.
