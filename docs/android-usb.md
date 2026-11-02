# Experimental existing USB device adapter

`android-usb` connects the program to an owner-selected device on an existing trusted local ADB server, using the pinned Cua mobile controls through the [attached transport](android-attached-transport.md). Device-specific observations and identifiers are not included in this source snapshot.

## Configuration and account boundary

On the measured macOS arm64 host, supply the existing service arguments plus:

```sh
--android-python "$PWD/work/android/venv/bin/python" \
--android-usb-bridge "$PWD/integrations/android/attached_bridge.py" \
--android-adb-address 127.0.0.1:5037
```

The ADB server must already exist and the owner must have authorized the device. The program never starts/upgrades/kills that server, pairs devices, enables root, forwards ports, or imports device-side environment files. The endpoint must be literal loopback. `android.host.check` reports candidates without issuing device commands. `capabilities.android_usb` distinguishes configuration from runtime readiness and explicitly reports the hardware-validation gap. The normal local service remains USB-disabled unless both address and USB bridge are configured.

Create an environment through `environment.put` (API, CLI, or MCP) with:

```json
{
  "id": "test-phone",
  "kind": "android-usb",
  "android_package": "com.android.settings",
  "android_usb_serial": "OWNER_SELECTED_USB_SERIAL",
  "android_shared_device_assurance": true,
  "native_operations": ["android.battery.read"]
}
```

`android_shared_device_assurance` means the owner accepts use of the device's existing shared application state. It does not establish per-account storage isolation, Android user identity, or sign-in. The service refuses duplicate serials across environments and multiple accounts on one environment. A serial-wide kernel lease excludes cooperating helpers across service roots and package choices in this installation. A durable per-serial marker also prevents another service root from attaching after a helper dies or leaves an uncertain command. Other users/installations, manual ADB clients, malicious local servers and duplicate serials are outside that lease guarantee. Serial/USB metadata is server-reported, not hardware attestation.

`account.put` selects the environment. Existing account operation grants and artifact grants apply. Android authentication remains refused. USB log streaming and Perfetto settings are refused because those collectors currently depend on owned-emulator lifecycle assumptions. Explicit bounded `android_logcat` reads remain available; their timestamps do not prove action causality.

## Capture, tasks and saved Go

`capture.start` obtains the serial lease, selects the exact authorized transport and binds its USB descriptor and boot UUID. Every command rechecks inventory and includes a boot guard. Captures expose the existing fixed Cua controls: launch, snapshot, snapshot-bound tap/back, bounded logcat and battery read, plus [text, keys and scrolling](android-input.md) with protected input evidence and target preflight. Raw UI, PNG and logs remain encrypted and account-scoped. Events identify `target_type: android-usb`; an externally owned device has no claimed emulator PID.

Native tasks use the existing protected Android UI outcome contract. Takeover pauses agent mutations and exposes owner observation/control on the same attachment; Continue requires current state. The console uses the Android task controls for both environment types. Configuration and cleanup verification use API/MCP/CLI; the console has no dedicated USB setup or cleanup form.

Saved agent-authored application-API Go supports the declared Settings battery read. A separate [interactive Go path](android-workflows.md) supports a declared reset/input/submit/JSON Cua operation. Discovery evidence, fresh UI comparisons after version creation, exact account/environment binding and operation grants remain required. Jobs obtain their own attachment and release it at completion. No generic native API inference, Android authentication or arbitrary shell workflow interface is supplied.

## Interruption and recovery

Closing a capture, disconnecting an account or terminating the helper closes this adapter's control sockets and releases its lease. The device and server remain externally owned and running. Parent-death monitoring closes an orphaned helper; unexpected helper exit interrupts the live capture. The serial marker is persisted before device admission and stays uncertain after a killed helper, so losing the kernel lease alone cannot reopen the device in another service root. A lost transport or cancellation during a dispatched operation exits with uncertainty, preserving a durable cleanup fence. Restart marks unfinished captures interrupted and fences reuse. Actions are never automatically replayed.

Socket closure cannot prove that a device-side command ended or establish the outcome of an interrupted action. The owner must inspect the external device and reconcile any uncertain effect before calling:

```json
{
  "account_id": "phone-account",
  "run_id": "INTERRUPTED_RUN",
  "device_ready_assurance": true
}
```

with `capture.verify_cleanup`. The verifier acquires the same serial lease and holds it through receipt/state persistence; it sends no device commands. After saving the receipt, the coordinator explicitly commits release of the shared serial marker. EOF or an abandoned verification does not clear it. If the coordinator dies between its local receipt and the shared commit, the next refused admission creates an unresolved capture that the owner can verify again. Commit failures restore the local unresolved state where persistence permits; the shared marker remains authoritative for admission. The receipt proves local cooperating control release and records the owner's explicit readiness assurance. It does not independently verify the prior action outcome or terminate external processes. Interruption and the original cleanup error remain in history. Delegated callers cannot supply this assurance. Recovery permits fresh work, without replaying an interrupted task or job.

## Reproducible verification

```sh
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/workflow-android-usb ./cmd/workflow
work/android/venv/bin/python -m unittest integrations.android.test_bridge integrations.android.test_attached_bridge -v
work/android/venv/bin/python scripts/verify_android_usb.py
WORKFLOW_TEST_GO="$PWD/work/tools/go/bin/go" GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go test -race ./...
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go vet ./...
```

The product verifier requires the existing owned-emulator seed and catalog fixture on port 7320. It creates an APFS copy of the seed and a test-only loopback metadata proxy; production code has no emulator fallback option. A 30-second cold-boot settling interval precedes test-owner preparation. The owner force-stops Settings only on that disposable copy before attachment. Before product admission, the separate fixture owner warms Settings and may select the exact observed Android ANR “Wait” button at most twice through Cua Mobile. It retains those XML/PNG observations and reports the count. Failure to reach Settings then fails preparation. Product actions are not retried; bounded fresh observations may wait for a result. A system ANR dialog during product interaction fails the test instead of granting controls outside the configured app. Cleanup removes only the verifier's copied AVD after its owner and emulator exit, retaining reports and protected evidence.

The initial product run failed on an observed “System UI isn't responding” dialog after navigating toward Battery. Its failure and verified fixture cleanup are retained in `outputs/android-usb-first-attempt.json`. A second run with a cold-boot delay still met an ANR dialog and is retained in `outputs/android-usb-second-attempt.json`; delay alone did not establish readiness. A later run passed capture/takeover and exposed a verifier ordering error: a battery-service read invalidated the preceding UI snapshot, so validation correctly refused it. The verifier now takes a fresh UI snapshot after that read; `outputs/android-usb-stale-observation-attempt.json` retains the failed run. Current result: `outputs/android-usb-checks.json`; browser/Go regression: `outputs/android-usb-browser-regression.json`; helper tests, race tests and vet: `outputs/android-usb-helper-tests.txt`, `outputs/android-usb-go-tests.txt`, `outputs/android-usb-vet.txt`. Inspect the report status and individual checks; fixture success cannot establish physical USB support.

The completed 2026-10-22 run passed all 14 product checks, including three fresh browser/Go comparison cases and final owned-runtime/copy cleanup. Its fixture preparation recorded one ANR Wait action. Fifteen Python helper/protocol tests, the full Go race suite and vet also passed.

The verifier covers cross-service lease exclusion and durable refusal after helper death, protected artifacts, target provenance, task takeover/Continue/outcomes, fresh Go validation and routine execution, API/MCP/CLI, idle coordinator death, live helper death, owner cleanup assurance and unchanged device retention. In-flight cancellation uncertainty, cross-root refusal, aborted cleanup and explicit cleanup commit have separate synthetic protocol/helper tests. Physical hot unplug/replug, actual phone authorization/boot behavior, real app state, host trust, authenticated remote control and production account recovery still require independent work and validation.

Display readiness and reproducible actual-phone checks: [android-readiness.md](android-readiness.md). Snapshots and controls now require observed awake/unlocked state; diagnostic capture and fixed battery reads do not unlock the device.
