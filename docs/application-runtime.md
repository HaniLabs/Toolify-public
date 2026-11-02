# Application API runtime foundation

The Go workflow manager supports `mode: application-api` with `transport: native`. The product service now admits one measured read-only operation: `android.battery.read` for a local Cua Android emulator configured with `com.android.settings`. This includes account grants, fresh native UI outcome validation, owned device jobs and schedule dispatch. Other native operations, desktop platforms, Android authentication and writes remain unavailable.

## Runtime and authority

A native version is immutable Go source with evidence references and a list of logical operation IDs. It must be read-only, have no HTTP origins and request no browser authentication handoff. The manager accepts native operations only through `RunApplication`; ordinary HTTP execution cannot supply that authority. Unbuilt and unvalidated versions cannot run routinely. Validation execution remains a distinct internal entry point.

The host resolves each logical operation to an explicit read-only adapter callback, a call budget and its domain validation. Saved source cannot select a process, device, serial, command, path or arbitrary URL through this interface. A read-only callback declaration is a trusted adapter assertion, not automatic proof that arbitrary callback code has no side effects.

The compiled process receives `WORKFLOW_NATIVE_URL` and an ephemeral `WORKFLOW_NATIVE_TOKEN`. It sends a POST to `/v1/call`:

```json
{"operation":"android.battery.read","arguments":{}}
```

The response contains `result` with the adapter's JSON value. Host callbacks receive a cancelable context and must validate their own argument schema and honor cancellation. A host that ignores cancellation is not an admitted adapter; the broker waits for admitted callbacks to settle rather than claiming they stopped.

macOS Seatbelt permits only the broker's ephemeral loopback port and restricted loader/runtime files. No browser cookies, product API bearer token, direct Android transport, writable file access or subprocess capability is supplied to the saved Go process. Exact known broker tokens are scrubbed from returned process output/errors. The callback may return data explicitly authorized for that workflow; general secret recognition and adversarial local-host containment are not claimed.

The broker requires its capability, exact endpoint and host, and rejects browser Origin requests. It admits at most 32 pending handlers, 32 operation calls per execution and each operation's smaller budget. Callback execution is serial because native operations may share one runtime. Input is bounded to 32 KiB and output to 1 MiB. Unknown request fields, trailing JSON, unknown operations, exhausted budgets, malformed/oversized results and callback failures refuse execution. Successful output alone cannot conceal a failed native operation or a run that invoked no operation.

Close cancels and joins admitted callbacks. Native reports retain operation IDs, counts, success/failure, byte counts and host start/end times; they omit raw arguments, results, tokens and private adapter error strings. These times are host observations, not native process causality.

## Fixed Android battery observation

`capture.action` now accepts `android_battery` with an empty argument object when the configured package is `com.android.settings`. The Cua bridge checks the device boot binding, issues exactly `dumpsys battery`, parses one each of `level`, `scale` and `status`, and checks the boot again. The measured contract requires scale 100, level 0–100 and status 1–5. Duplicate, missing or out-of-range values fail.

The raw diagnostic and normalized fields are saved as an encrypted `android.battery` JSON artifact. Ordinary evidence search exposes only scope/hash/size and diagnostic provenance. Retrieving the content requires explicit `evidence.artifact` permission. This is a read-only system-service command interface; it is not app-internal instrumentation or proof of a causal relationship with a UI action.

The agent-authored `examples/androidbattery/workflow.go` selects a percentage or a full-capacity boolean from the reading. It was written after inspecting recorded Cua UI and protected service data. The observed UI displayed `100 %` and `Charged` while the service's status code was 2. The example therefore defines `full` as `level == scale`; it does not incorrectly treat a status-code equality as the UI's charge-state wording.

## Internal runtime reproduction and measured boundary

```sh
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/workflow-native ./cmd/workflow
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/verify-native-runner ./scripts/verify_native_runner
work/android/venv/bin/python scripts/verify_native_runtime.py
```

The verifier creates a private service/account and discovery capture, observes Settings through Cua, records the fixed service diagnostic, closes discovery and opens a different capture for outcome checks. It reuses the checked-in agent-authored source; it does not generate source from a trace.

To avoid a constant-output demonstration, the trusted fixture setup uses Cua ADB transport to set the **owned test emulator's simulated** battery level to 73 and then 41, with exact emulator process, serial and boot checks. These setup commands are outside the saved workflow and are not exposed as product capabilities. The verifier observes the changed percentage through Cua before each Go case. It compares percent=73 and full=false, then repeats a percent request against the changed state and requires 41. It resets simulation before cleanup, including on failure when possible.

The internal runner uses a private `native-workflows` version store and the verifier's host callback. Its product API token stays outside the compiled process. The callback calls the scoped capture API and reads the protected battery artifact. The recorded test promotion is local to that verifier store; it does not establish product API promotion, delegated grants, device-owning job execution or schedules. Reports explicitly retain these missing integrations.

`outputs/native-runtime-checks.json` and `outputs/native-runtime-execution.json` retain the source version, discovery/outcome references, native operation audits and observed outputs. Unit tests also run a real compiled Go process under Seatbelt to check direct network, host-file and subprocess denial, withheld HTTP/session authority, token scrubbing, and callback cancellation/joining. Mock callback tests are reported as runtime contract tests, not platform evidence.

## Product workflow lifecycle

Create an immutable `android-emulator` environment with `android_package: com.android.settings` and `native_operations: ["android.battery.read"]`. Environments without this opt-in retain capture/task support without native execution authority. The owner grants each selected principal the usual API operations and a separate account `native_operations` map, for example `{"agent": ["android.battery.read"]}`. Unknown operations, other packages, browser/native mismatches and undelegated calls fail before device startup. Account access replacement, revocation and disconnect retain the existing cancellation, draining and schedule-disable behavior.

The agent submits evidence-linked source through `workflow.create`, specifying the native mode, read-only contract, no HTTP origins/authentication and the declared operation. `workflow.build` uses the ordinary compiler. An unbuilt or unvalidated native version cannot launch a device job.

For `workflow.validate`, open a standalone capture distinct from discovery and use Cua to navigate to Settings Battery. Each of 2–20 distinct input cases cites its current `android_snapshot` action-end reference, an expected JSON result, and a `native_outcome` projection: `android.battery.percent` or `android.battery.full`. The validator requires explicit `evidence.artifact` permission because it reads protected UI. These projections return exactly `{"value": number}` or `{"value": boolean}`. Full means the displayed percentage equals 100, not a particular charging status. The evaluator is measured against the English Android 14 Settings UI, requires the Battery usage label and one visible TextView percentage, and rejects ambiguous, off-screen, foreign-package, stale or wrong-boot evidence. It does not infer generic application semantics.

The validator reserves the capture against concurrent agent/operator actions, checks the submitted snapshot, and independently obtains fresh Cua snapshots before and after **each** Go execution. The native service value is never used to manufacture the UI expectation. A changed/missing UI or mismatching execution refuses validation. Stored comparisons include native broker audits and ordered before-snapshot, native-operation and after-snapshot evidence references. Failed execution comparisons remove promotion; successful promotion rechecks the live capture and account revision. The capture remains open for further discovery or explicit stop.

A routine `workflow.run` creates a durable job and obtains its environment lease before boot. A startup handshake confirms the Python helper has installed cancellation handling before admitting device creation. Revocation before that handshake completes closes the helper without starting ADB or an emulator; a focused test covers this early-start race. The job records its capture ID before launching Cua, invokes only its declared native callback, joins device cleanup, then releases the lease. Interactive actions cannot take over a job-owned capture. No model call occurs on normal execution. Native result metadata and action evidence references remain with the job; default provenance-preserving retention keeps those runs. Unverified cleanup retains the existing environment fence and owner cleanup-verification path. Restart uncertainty does not replay work.

Schedules use the same runner and recheck their creator, account revision and native-operation grant. Revocation cancels startup/execution, waits for owned work to settle and disables recurrence. Android authentication recovery and native writes are still unavailable.

Product verification:

```sh
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/workflow-native-product ./cmd/workflow
work/android/venv/bin/python scripts/verify_native_product.py
```

The verifier uses a private product service and a delegated principal. It checks missing grants, unvalidated execution and forged UI outcomes; promotes against independently observed simulated levels 73 and 41; then runs the saved version in a new job-owned emulator with reset battery state. It also checks scheduled dispatch and revocation during startup. Its report is `outputs/native-product-checks.json`. Test-only battery simulation remains outside the product operation and saved Go source.

Broader native adapters, configurable UI projections, Android authentication and other native platforms remain separate work. The measured interactive Cua/Go runtime and its product grants, promotion and owned browser lifecycle are described in interactive-runtime.md; production authentication and hybrid execution remain incomplete.
