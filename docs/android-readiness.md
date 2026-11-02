# Android display readiness and physical-device check

Android snapshots now bracket XML/PNG collection with bounded read-only `dumpsys window policy` observations. The parser admits the explicit AOSP `KeyguardServiceDelegate` fields for showing, input restriction, screen state and interactive state. It requires exactly one section, all four recognized fields and no duplicate or unknown required values. The source contract is the Android framework's [KeyguardServiceDelegate dump](https://android.googlesource.com/platform/frameworks/base/+/bc7d429e0a755169ed506faec6a6d23500c823a8/services/core/java/com/android/server/policy/keyguard/KeyguardServiceDelegate.java).

A snapshot exposes controls only when both observations show an awake, on, unlocked, unrestricted display and the existing package/window checks also pass. The `readiness.before` and `readiness.after` objects retain normalized observed fields and their source. Unknown layouts yield `status: unavailable` and `ready: false`. Raw Window Manager output is not copied into public metadata. Passwords, account identifiers and arbitrary diagnostic strings are not extracted by this parser.

Launch, tap, Back, text chunks, Enter/Backspace and scrolling recheck readiness before Cua input. A failed check invalidates outstanding refs. Text typing checks before every Cua chunk, so a lock detected after partial delivery stops further chunks without replay. Read-only battery observations remain available when the screen is locked. The adapter never wakes, unlocks, dismisses a lock screen, changes a timeout or changes trust settings.

These are sequential observations, not an atomic lock: the screen can change after a check, and readiness does not prove the active Android account, application identity or business outcome. Unknown vendor/OS output intentionally prevents control until that format is independently supported. Host authorization, USB transport binding and the existing per-command boot guard remain separate prerequisites.

## Physical-device evidence

Physical-device observations and identifiers are private. An operator can use the controlled procedures below with an explicitly authorized device; the presence of this guide does not certify a particular device or production workflow.

## Reproduce

Place the owner-selected test phone's exact serial in a private local file. Authorize the host on the phone. Use the trusted loopback ADB server configured for that device:

```sh
work/android/venv/bin/python scripts/verify_android_physical.py \
  --serial-file <private-serial-file> --adb-address <configured-loopback-adb-endpoint>
```

Alternatively, `--private-adb` explicitly starts a separate foreground loopback ADB host limited to that serial, reusing this workspace's Android key directory. The verifier records its listeners, terminates only its own process and verifies exit. Product attachment itself still never starts or kills an ADB host. Unknown host authorization or missing USB metadata fails admission; there is no emulator fallback.

The default check observes only. For a local owner-approved Settings UI check on an unlocked test device, add `--open-settings`; it launches Settings once only after a ready observation, then requires a native interactive snapshot. The script never unlocks the phone. It reports `needs-owner` when the recognized display state is blocked, and `failed` when required observations or cleanup fail. A successful diagnostic alone does not validate saved workflows or physical hot-unplug recovery.

Helper and protocol tests:

```sh
work/android/venv/bin/python -m unittest \
  integrations.android.test_readiness integrations.android.test_bridge \
  integrations.android.test_input integrations.android.test_attached_bridge -v
```

Controlled helper tests cover unknown/missing/duplicate fields, locks between observation and dispatch, a screen transition during snapshot collection and stopping between text chunks. The emulator regression covers fresh independent Cua/Go comparisons, a held-out query after restart, delegated access, CLI/MCP, scheduling, reservation, cancellation and revocation recovery, device retention and fixture cleanup. The browser/Go regression covers fresh cases. Reports are `outputs/android-readiness-go-checks.json` and `outputs/android-readiness-go-browser-regression.json`. The full Go race suite and vet passed. These runtime checks use a real emulator with synthetic USB metadata.

## Physical workflow verification

Run the controlled verification only with an explicitly authorized, unlocked test device and reconcile any external effects. Device-specific results and identifiers are not included in this source snapshot.

The verifier reports `needs-owner` when the recognized display state is blocked.
Physical-device support remains limited to the documented readiness and
workflow checks; this does not establish broad device or hot-unplug coverage.

To reproduce after unlocking the authorized test device:

```sh
work/android/venv/bin/python scripts/verify_android_physical.py \
  --serial-file <private-serial-file> --private-adb --open-settings \
  --verify-workflow --output outputs/android-physical-workflow-checks.json
```
