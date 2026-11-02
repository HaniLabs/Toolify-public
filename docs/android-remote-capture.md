# Account-scoped remote Android capture

The experimental `android-remote` environment connects the existing product capture, task, takeover and native Go paths to the pinned SSH transport in android-remote-control.md. Cua owns device interaction. The coordinator remains on the measured macOS arm64 host; this does not add another host execution sandbox or Android authentication.

## Owner configuration

Configure `--android-remote-host-config` as described in android-remote-host.md. The host forced-command configuration must include the selected device mapping from android-remote-control.md. Then create an immutable environment through `environment.put`:

```json
{
  "id": "remote-phone",
  "kind": "android-remote",
  "android_remote": {
    "host_id": "12345678-1234-1234-1234-123456789abc",
    "host_key_sha256": "SHA256:REPLACE_WITH_ACTUAL_HOST_PIN",
    "device_id": "phone"
  },
  "android_package": "com.android.settings",
  "android_shared_device_assurance": true,
  "native_operations": ["android.battery.read"]
}
```

The example pin is a placeholder. Admission checks the target UUID and canonical key fingerprint against startup authority, on both environment creation and each capture. Device IDs select a host-admin-controlled mapping, not a physical attestation. Host administrators must retain the intended mapping. The returned package, session, boot and ownership binding are checked before publishing a capture. Neither product callers nor saved Go choose a serial, ADB address, SSH endpoint, user, key, command or executable.

One host UUID/device mapping belongs to one environment, and one environment to one account. The shared-device assurance acknowledges that app data belongs to the external device; this is not account data isolation. Local/remote helpers on the same host installation also share the serial lease. Authentication, streaming, Perfetto, APK install and HTTP interception remain unavailable on this adapter.

## Ownership and recovery

Private service state saves `android_remote_ownership[run_id]` before the SSH control command: host address/user/UUID/key pin, device mapping and random session ID. Public capture records omit this authority record. Account-scoped native observations retain the actual device serial and boot, target kind `android-remote`, encrypted UI/log/battery originals and explicit cross-host clock uncertainty. Host PIDs are never signaled by the product.

Remote capture start also retains the authenticated runtime binding as an encrypted artifact. The public journal still redacts its session identifier. Saved interactive discovery reads the protected binding and checks its exact host/device/session/package against private ownership; redacted metadata alone cannot establish that match. Missing or malformed originals and mismatched authority are rejected. Older captures without this artifact require fresh discovery.

Normal capture stop, workflow completion and disconnect require acknowledged remote release. Restart or connection loss preserves the interruption and cleanup fence, with no replay. `capture.verify_cleanup` requires the owner, an idle account, exact recorded authority and `device_ready_assurance=true` after inspecting the device and reconciling possible effects.

The remote host holds its serial lease while returning proof that the recorded control session is absent. The service appends a durable cleanup receipt before sending the host commit. It only settles the capture/account fence after an acknowledged commit. A crash before commit retains the host fence; a crash after commit can retry against the same matching released marker. Foreign or missing host markers are refused. Cleanup issues no device commands and never proves the outcome of an interrupted action.

A durable preparation checkpoint now distinguishes a capture that never enabled remote control from one that could have dispatched. An owner may settle an exact prepared checkpoint with no recorded ownership without contacting the host or asserting device readiness. Missing, malformed or dispatch-enabled checkpoints do not receive this proof.

If dispatch was enabled but the host has no admission marker, cleanup first writes a durable session tombstone while holding the device lease. A delayed control request for that same session is thereafter refused. Abandoning cleanup retains the tombstone; an explicit commit settles it without replacing another released session's device marker. A live or uncertain foreign marker, foreign session state or invalid checkpoint remains refused. This handles the gap between client dispatch and host admission without assuming a missing marker proves no in-flight command. A host mapping or authority changed outside the product must be restored before cleanup of its prior recorded session. The product does not delete external state to force recovery.

## Validation

Run `scripts/verify_android_remote_capture.py` with the private candidate binary `work/workflow-android-remote`. It uses an actual restricted OpenSSH server over loopback and pinned Cua against a separately owned real Android emulator with explicitly synthetic USB metadata. Reports are in outputs/android-remote-capture-checks.json and outputs/android-remote-browser.json. This topology does not prove a separate physical remote host or real WAN failure behavior.

The test covers public API/MCP/CLI, encrypted evidence grants, task pause/owner action/Continue, protected completion, fresh Settings Battery Go/UI comparisons, a saved job, service death/restart, explicit owner recovery, and preserved external ownership. A browser regression follows emulator cleanup. Full Go race/vet checks are required separately. Declared interactive Android policies share this adapter. The controlled catalog and actual operator console now pass the separate local SSH verifier documented in android-workflows.md; arbitrary remote app workflows remain unverified.

Lifecycle and permission checks apply to their controlled fixtures; private deployment and device details are not included in this source snapshot.

Four additional deterministic real coordinator-crash checks cover preparation, dispatch-enabled state, durable cleanup receipt and acknowledged host commit. They use a real restricted SSH host and an ADB fixture that rejects inventory, issuing no device commands. Each preserves historical errors, rejects new capture admission until owner cleanup and prevents delayed session reuse. See outputs/android-remote-crash-checks.json.

The catalog verifier passes 22 checks plus three fresh browser/Go comparisons, including actual Cua console input/submission and same-task Continue. Cancellation and revocation exercised uncertainty fencing and explicit owner recovery. The first discovery failure and a later emulator observation failure are retained separately; neither is counted as a passing run. See outputs/android-remote-go-checks.json and android-workflows.md for reproduction and scope.
