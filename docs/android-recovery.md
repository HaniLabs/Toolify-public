# Android cleanup recovery

`capture.verify_cleanup` is an owner-only API/MCP/CLI operation for an interrupted, failed or completed local Android capture with unresolved cleanup. It addresses process-death recovery: a restarted service cannot infer emulator shutdown from its old state file. The operation verifies host quiescence before allowing that environment to start a new capture.

```json
{"account_id":"native","run_id":"the-interrupted-run"}
```

Call it through `workflow call capture.verify_cleanup`, the corresponding MCP tool, or `/v1/call`. The caller supplies no process ID, path, command or override flag. The service resolves the account's immutable environment and the capture's scope. Tracked macOS browsers have a separate verifier described in browser-recovery.md. Experimental USB cleanup uses a different contract: serial-lease release plus explicit owner device-readiness assurance, without proving prior device-command outcomes. See [android-usb.md](android-usb.md). Authenticated remote cleanup remains unavailable.

## Verification contract

The coordinator refuses active account calls, jobs, capture teardown or environment leases. It temporarily fences ordinary admission and account policy changes, including on an already disconnected or cleanup-fenced account. It then starts a read-only helper through the configured pinned Android bridge.

The helper acquires the same exclusive host lock used by the Android runtime and standalone verifier. While holding it, the helper checks the macOS process inventory for commands referring to the workspace SDK, runtime SDK overlay or the exact environment state path. It also requires ports 5039, 5554, 5555 and 8554 to have no TCP listeners. Missing inspection facilities, malformed inventory, inspection errors, occupied ports, a live runtime or a held host lock all refuse verification. Another account using this workspace's Android runtime can therefore delay recovery even when its own AVD is separate.

This is conservative local adapter verification. It is not a general forensic inventory, an adversarial local-user boundary or proof that renamed/copied runtimes cannot access the filesystem. The host and configured runtime files remain trusted. A command mentioning one of the protected paths can cause refusal even if it is only inspecting that path. No process is signaled, no device command is issued and no AVD file is deleted, reset or repaired by this API. Stop the actual owned runtime through its normal controls or resolve the reported host condition before retrying; repeated calls never force recovery.

The helper keeps the host lock until the coordinator appends a scoped `capture.cleanup_verified` receipt and atomically saves the capture's `cleanup_verification` record. That record includes the verification time, method and evidence reference. Failed persistence or cancellation leaves cleanup unresolved. The original `cleanup_error`, capture state, task state and missing-evidence report remain intact. Inspect `cleanup_verification` alongside the historical error; an old error is not erased to imply the original shutdown succeeded.

If a durable account change was blocked by this cleanup failure, verification settles it only after all relevant capture cleanup failures are resolved and any requested local handoff erasure succeeds. The account's connection state and policy revision are preserved. A disconnected account stays disconnected and requires a separate reconnect. Interrupted tasks and canceled schedules are not replayed. A new capture must be explicitly requested.

The proof establishes current absence of the measured adapter's host resources. It does not establish AVD data integrity, crash persistence of application state, complete trailing evidence or the outcome of an interrupted application action.

## Reproduction

```sh
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/workflow-android-recovery ./cmd/workflow
work/android/venv/bin/python scripts/verify_android_recovery.py
```

The verifier uses a private service/state directory and a real Cua Android emulator. It identifies that service's bridge and its exact emulator/private-ADB children, deliberately kills the test bridge and service, and restarts the service. Recovery must refuse the still-running orphaned runtime without terminating it. The verifier then explicitly terminates only its previously identified test children, checks occupied-port and non-owner refusal, and verifies cleanup. It restarts the service again, proves the receipt and interrupted task persist, opens a different capture in the recovered environment, observes Settings through Cua and stops cleanly. These destructive fault injections belong only to this private test harness, not the recovery API.

`outputs/android-recovery-checks.json` records the measured results. Unit tests additionally cover incomplete proofs, account isolation, non-delegable permission, cancellation, policy-change serialization, disconnected-account preservation and state-write failure. The full Go race suite, `go vet` and Android Python tests remain required.
