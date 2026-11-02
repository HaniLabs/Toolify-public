# Android device-host inventory

`android.host.check` is an owner-only prerequisite diagnostic for physical-device support. It queries an **existing** trusted local ADB server using only `host:version` and `host:devices-l`. It does not start, upgrade or kill an ADB server; select a transport; pair/connect a device; or issue shell, root, install, screenshot or input commands. The emulator adapter still owns its separate lifecycle. Experimental USB capture and takeover are described in [android-usb.md](android-usb.md). The physical Settings Battery workflow is separately verified; per-account device data isolation and remote control remain incomplete. Authenticated host-only inventory is now available through the separate android.remote_host.check operation (android-remote-host.md).

Configure the service with `--android-adb-address 127.0.0.1:5037` only when that address is an intended existing server. An omitted flag returns `unconfigured`. The server address must have a literal loopback IP and canonical port 1..65535; hostnames, remote addresses, environment fallback and per-call overrides are refused. Invalid service configuration fails before state creation. Local TCP is a trust boundary, not authenticated remote hosting or proof of the listening process's identity.

```sh
printf '{}' | work/workflow call android.host.check
```

The same operation is available through `/v1/call` and MCP `android_host_check`. No account grant can delegate the operation; serials, model/product and USB topology are visible only to the owner. Audit records record access, not the returned inventory. `capabilities.android_host` exposes configuration and scope without device metadata.

The report has `unconfigured`, `unavailable` or `observed` status. An observed empty list means the queried server reported no devices at that moment. Unavailable/malformed results never reuse an old list or return partial candidates. The numeric server version is the ADB protocol version, not the installed platform-tools release. A single three-second deadline covers both connections; caller cancellation closes an active connection. Responses are bounded to 65,535 bytes and 128 devices. Duplicate serials/transport IDs, malformed descriptors, unsupported control/non-ASCII characters and excessive inventories are rejected. Server FAIL text is withheld.

Each row retains the reported state and recognized descriptors. A USB candidate requires `device` state, a USB descriptor and a nonzero transport ID, with emulator/network serial patterns excluded. Unauthorized, offline, recovery, missing transport IDs and permission-denied entries are not candidates. Candidate means only **server-reported attachment metadata**. It does not attest a physical device, account, installed application, Cua readiness or permission to interact. Unknown descriptor keys are ignored; unknown states cannot become candidates. Transport IDs and serials are not durable device identities. Version and inventory use separate connections and are not an atomic snapshot.

## Verification

```sh
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/workflow-android-host ./cmd/workflow
work/venv/bin/python scripts/verify_android_host.py
WORKFLOW_TEST_GO="$PWD/work/tools/go/bin/go" GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go test -race ./...
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go vet ./...
```

The integration checker creates a private service and a foreground pinned platform-tools ADB server on a separate loopback port. A random nonexistent `--one-device` selector excludes physical USB devices from this test. Its owned server is terminated by PID, never by a shared `adb kill-server` command. Tests exercise absent server, actual empty inventory, owner denial, fixed configuration, API/CLI/MCP, server exit and the real Cua browser/Go broker regression. The ADB test has no physical device and cannot establish USB operation. Unit tests cover synthetic USB/emulator/network classifications, malformed frames, duplicate identities, limits and cancellation.

Evidence: `outputs/android-host-checks.json`, `outputs/android-host-browser-regression.json`, `outputs/android-host-tests.txt`, and `outputs/android-host-vet.txt`. The initial live attempt failed because pinned ADB's listener syntax rejected the numeric hostname in `-L tcp:127.0.0.1:PORT`; the verifier now uses ADB's supported `tcp:localhost:PORT` listener syntax. The product client still dials a literal loopback IP.

## Next device-host work

The experimental USB adapter integrates the attached transport with account scopes, serial leases, protected capture, takeover and owner-assisted recovery. Physical-device outcomes depend on an authorized device and are not certified by the source alone.

Protocol reference: [Android host services](https://android.googlesource.com/platform/packages/modules/adb/+/refs/heads/main/docs/dev/services.md). The implementation is a host inventory client, not a new UI automation framework.
