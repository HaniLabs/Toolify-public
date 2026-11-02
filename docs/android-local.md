# Local Android adapter check

The standalone program uses Cua Sandbox 0.9.1's `AndroidEmulatorRuntime`, `ADBTransport` and `Mobile` for an owned Android 14 / API 34 emulator on macOS arm64. This standalone check is separate from the main API. The [account-scoped capture adapter](android-capture.md) now uses the same runtime through the program. It demonstrates native Android UI observation and interaction, bounded process-log evidence, and cleanup. It does not establish Android account leases, product evidence storage, API/MCP/CLI device tasks, or saved Go execution.

## Reproduce

Use Python 3.12 or newer on macOS arm64. Installation needs several GB of disk and a network connection. The Cua installer accepts the Android SDK licenses. Java is pinned by archive SHA-256; the Python dependency set is version pinned. Cua's SDK installer downloads current revisions for its fixed package names, so this is not an immutable SDK build. Installed `source.properties` files are recorded in `work/android/installed.json`.

```sh
python3 scripts/bootstrap_android.py
work/android/venv/bin/python -m unittest integrations.android.test_launch
work/android/venv/bin/python -u scripts/verify_android.py
```

The bootstrap writes only under this repository's `work/android`. It does not alter the separate Cua checkout or the browser virtual environment. The verification takes an exclusive local file lock, refuses an occupied ADB server port 5039, and launches a foreground private ADB server. Cua chooses an emulator port pair and owns the AVD and emulator process. Its dedicated AVD is retained for another check. No USB device or remote host is selected, no APK is downloaded, and no root gesture or arbitrary text/shell input is exposed by the check.

Every UI dump uses a fresh UUID path: UIAutomator can return zero without updating a file, so a reusable path could silently return stale XML. A failed fresh dump cannot pass as a current observation. After boot, the check retries a transient UIAutomator null root at most three times, preserving each screenshot and never retrying a UI mutation. It restarts only the dedicated emulator's Settings app with `am start -S -f 0x10008000` (new task and clear task), opens its main activity, observes the exact Battery label and its bounds in the UI dump, taps through Cua Mobile, and verifies Battery usage navigation and the displayed charge against `dumpsys battery`. Screenshots and UI dumps are sequential observations, not an atomic frame/tree pair. The final PNG is captured after the UI dump to reduce transition lag. It records PNGs, native UI XML, device boot ID, Settings PID, a host/device clock sample and up to 200 retained logcat records for that PID. Boot and PID are checked again afterward. Logs may predate the action; proximity is not causal evidence, and clock uncertainty is unmeasured. This is not continuous collection or network interception.

Artifacts are private local files under `work/android/evidence`, with hashes and sizes in `outputs/android-checks.json`. Each saved artifact has a 2 MiB admission limit; Cua transport buffers the command output before this check, so this is not a streaming memory bound. Raw log text and UI are not copied into the summary. This scratch store does not replace the product's encrypted account-scoped evidence journal. Use only this dedicated test AVD without personal accounts.

## Measured runtime adaptation

Cua 0.9.1 unconditionally starts the emulator with `-grpc PORT`. With emulator 37.2.12 this opened an unused wildcard listener. `integrations/android/emulator_launch.py` removes that override through a local SDK overlay, explicitly enables the emulator's JWT default, and refuses caller-supplied gRPC options. The SDK files are unchanged. Cua still handles AVD creation, boot and interaction; all interaction here uses its ADB transport. Runtime metadata is corrected to `grpc_port: null` rather than repeating Cua's assumed port. This means the adapter exposes no gRPC endpoint; it does not claim the emulator has no default internal services.

The verifier inspects listening sockets of the exact owned ADB and emulator PIDs. All listeners must be loopback, and Cua's original unauthenticated gRPC port must be absent. If the startup log reports a control gRPC service, it must report loopback and JWT. No such service is assumed from a generic loopback listener. Additional emulator loopback listeners have not been individually identified and are recorded, rather than incorrectly claiming console/ADB are its only services. This is a measured compatibility adapter for the pinned runtime, not a supported upstream gRPC configuration interface.

Cua's `ADB_SERVER_SOCKET` needs `tcp:5039` for a local server; specifying `tcp:127.0.0.1:5039` prevented server startup in the initial probe. Environment variables are configured before importing Cua, because it resolves AVD paths at import time.

## Remaining product work

Local account/environment leases, isolated AVD state, encrypted UI/log artifacts, capture API/MCP/CLI, disconnect/reconnect and Bench export are now implemented in the separate service adapter. Durable tasks with native UI outcomes and paused owner control are also implemented in the service adapter. Distributed device-host registration, Android authentication coordination, bounded live log collection and loss accounting, USB and authenticated remote-host validation, and saved Android operations beyond the configured Settings battery read remain unimplemented. See [application API workflows](application-runtime.md) for product grants, validation and execution. Native Android screenshots do not establish macOS Accessibility or Screen Recording grants. Windows/Linux hosts and physical device integrity requirements remain unverified. Upstream Cua's multitouch path calls `adb root`; that path is not used or advertised for physical devices.
