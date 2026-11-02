> Product integration update: [experimental USB adapter](android-usb.md) adds accounts, serial leases, tasks, workflows and owner-assisted recovery. The transport evidence below retains its narrower scope.

# Existing-device Cua transport

`integrations/android/attached_transport.py` adapts the pinned Cua Sandbox 0.9.1 `ADBTransport` underneath its existing `Mobile` controls. The experimental product adapter now builds on this transport; its account, lease, takeover and recovery boundaries are documented in [android-usb.md](android-usb.md). This document describes the narrower transport verification. Physical USB hardware and authenticated remote hosting remain unverified.

The installed Cua transport starts the ADB daemon in `connect`, selects devices by serial, sources `/data/local/tmp/.cua_env` before shell commands and exposes a multitouch path that calls `adb root`. Those behaviors are unsuitable defaults for a borrowed physical device. The adapter replaces transport delivery only. Cua `Mobile.tap` and `Mobile.back`, Cua screenshot/size handling and the existing fixed-operation `Device` wrapper remain the interaction implementation.

## Binding and lifecycle

The caller supplies a literal loopback ADB address, exact serial and positive transport ID. Attachment requires the measured ADB host protocol version 41, a unique authorized inventory row and, by default, a USB descriptor excluding emulator/network serial patterns. It then obtains a canonical device boot UUID and confirms `sys.boot_completed`. The internal `require_usb=False` setting exists for the emulator integration test; it is not exposed by a product API or silently selected when USB is absent.

Before each command, the adapter rechecks the selected serial, transport ID, `device` state and unchanged USB descriptor. It selects `host:transport-id:ID` on the command's own socket and puts a boot-UUID guard immediately before the command. A different boot refuses execution. This reduces selection races; it does not authenticate a physical device, defeat a malicious local ADB server, establish account isolation or prevent a device from rebooting during a command. Metadata and initial identity originate from the configured server/device.

No ADB executable, subprocess, environment-file source, automatic daemon startup/upgrade, pairing, reconnect, root or port forwarding is used. Only host version/inventory and selected shell-v2 services are sent. Cua's PNG `exec-out screencap -p` request is delivered through the same guarded shell-v2 framing, retaining its binary stdout. The transport is not a user-facing arbitrary-shell API; the coordinator must expose only the existing fixed `Device` operations and enforce leases/account authority above it.

A framed nonzero command exit reports a generic failure. It does not retry the command. The fixed `Device` wrapper can retry fresh UI observations, and invalidates snapshot refs before a mutation. A malformed/truncated/oversized response, timeout, cancellation, missing/changed transport or failed boot guard closes and permanently fences the attachment. Ordinary command failures and lost-transport outcomes are deliberately distinct.

Disconnect closes only this adapter's sockets and refuses new commands. It does not terminate the external ADB server or device. Closing a socket does not prove that an in-flight device command had no effect or that every device-side process ended. The product adapter requires durable cleanup fencing and explicit owner outcome/readiness inspection before reuse; see android-usb.md. Socket closure alone remains insufficient.

## Bounds and verification

Host replies are limited to 65,535 bytes and 128 rows; duplicate serials and transport IDs are refused. Device stdout plus stderr are bounded to 2 MiB, with at most 4096 shell frames per command. Shell framing requires known stdout/stderr/exit IDs and a one-byte exit status. Initialization has a 15-second deadline; normal commands default to 15 seconds and cannot exceed 30 seconds through this adapter. Cancellation closes sockets, without blocking subprocess workers. Server errors and device stderr are not interpolated into ordinary failure messages.

```sh
work/android/venv/bin/python -m unittest integrations.android.test_attached_transport -v
work/android/venv/bin/python scripts/verify_android_attached.py
```

The live verifier starts the existing owned-emulator bridge, then attaches the new transport to that runtime using the explicit internal emulator-test setting. The test owner force-stops only Settings on its disposable copied emulator before attachment, matching the existing verifier's fixture precondition. It allows the existing two-second settling interval after launch/navigation and up to three fresh Device snapshot attempts within a 90-second observation deadline while a cold-booted app settles; preceding UI actions are never replayed. It exercises actual Cua controls, private on-disk UI/PNG evidence, Settings battery comparison and bounded logcat. It deliberately changes the expected boot UUID and verifies that Cua Back is refused without navigation. After detach, the original owner must still read the same device boot. Only the original owner stops the emulator/server.

The verifier requires an existing controlled emulator seed and sufficient free disk space; provisioning and storage needs vary by host.

A test may encounter transient device UI failures. These must remain failed or incomplete observations and must not be hidden by retries.

The protocol tests use real pinned Cua `Mobile` calls against an in-process ADB protocol fixture and prohibit `subprocess.run`; they cover exact transport selection, reboot/USB-path/authorization changes, malformed responses, bounded output, cancellation, and root/forwarding refusal. These synthetic cases do not establish physical USB behavior. See `outputs/android-attached-checks.json` and `outputs/android-attached-tests.txt` for current results. The separate browser/Go regression and full race/vet checks remain in `outputs/android-attached-browser-regression.json`, `outputs/android-attached-go-tests.txt` and `outputs/android-attached-go-vet.txt`.

Protocol references: [ADB host services](https://android.googlesource.com/platform/packages/modules/adb/+/refs/heads/main/docs/dev/services.md) and [Android shell protocol](https://android.googlesource.com/platform/packages/modules/adb/+/43231f1dabbb1d2cf82b605b8d667b1583b87c7e/shell_protocol.h).
