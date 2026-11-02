# Linux session D-Bus evidence

An immutable `linux-space` environment can opt into `linux_dbus: true`. Cua continues to own all desktop input and observations. The collector sends a fixed embedded read-only Python observer through Cua CLI streaming guest exec; the public API cannot supply a program, command, bus address or match rule. The tested host is macOS arm64, Cua CLI 0.7.0, with Ubuntu 24.04 arm64 in the existing local QEMU/HVF Space and embedded Driver 0.38.0. The guest needs Python Gio and `busctl`; missing facilities or an app with no existing session-bus connection fail capture startup.

```json
{
  "id": "linux-catalog",
  "kind": "linux-space",
  "space": {"name": "<registered-space-id>", "window_title": "Workflow D-Bus Catalog"},
  "linux_dbus": true
}
```

Replace the quoted placeholder with the Space ID registered in the target Cua
environment before submitting the environment.

After `environment.put` and account creation, use the usual `capture.start`, `capture.action` (`desktop_snapshot`/`desktop_act`), `evidence.search`, `evidence.artifact` and `capture.stop` operations through API, MCP or CLI. `capabilities.linux_space.linux_dbus` describes bounds. Omission disables observation, including for apps that have a session-bus connection. Environment policy remains owner-created and immutable. An account needs explicit `evidence.artifact` permission to retrieve decoded IPC payloads; evidence-search access alone is insufficient.

## Scope and provenance

Before attachment, the helper verifies the capture's Linux boot ID, PID and `/proc` start ticks. It maps at most 16 existing unique session-bus names to that exact PID, then monitors messages whose sender or destination is one of those names. A separate metadata connection issues a read-only `GetId`; observation of its reply confirms monitor readiness. Merely starting `busctl` or waiting a fixed delay does not establish readiness. The `linux.dbus.bound` event retains the bus ID, initial unique names, process epoch, guest helper/monitor PIDs, `busctl` version and embedded-helper hash. Existing Cua capture evidence retains Driver and CLI versions.

`linux.dbus.message` events retain the guest monitor's receive epoch and host receipt timestamp, exact process epoch, message type, serials, direction, raw length and checksum. Message headers, object paths, interface/method names and payloads remain encrypted artifacts. The artifact is `busctl` JSON with decoded values, not original D-Bus wire bytes. Ordinary search contains no message payload or arbitrary peer name.

Calls and replies share a `request_id` composed of bus ID, caller unique name and serial. A reply refers to an observed prior call using `request_evidence_ref`; missing calls are explicit. This is a protocol association, not proof of UI causality or business success. Action links are marked `inferred` only when a message reaches the host during a Cua call. Buffering, asynchronous work and unknown host/guest clock offset prevent stronger conclusions; clock uncertainty is recorded as unknown.

Capture limits are 4096 messages, 8 MiB of raw JSON, 64 KiB per message, 256-entry queues and 30 minutes. Bound-process identity and bus availability are sampled each second. Host and guest queue omissions, oversized/undecodable messages, budget exhaustion, missing final coverage and append failures remain visible in terminal coverage. The controller drains the observer before closing its Cua desktop connection and releasing the Space lease. App exit invalidates this capture; a replacement process requires a fresh capture.

The observer Cua client gets a dedicated host process group and private kernel birth identity. That ownership is persisted before the guest receives its binding and starts monitoring. Interrupted cleanup verification checks both the MCP client and all recorded observer groups under the same exclusive Space lease. This is host-client quiescence, not proof that a previously dispatched guest action had no effect. Normal shutdown requires the helper's final coverage; forced teardown retains cleanup uncertainty.

## Verified behavior

`examples/linuxdbus/app.py` is a controlled GTK catalog fixture. Its Lookup button calls a real read-only D-Bus method and renders the returned JSON. It is an evidence fixture, not a general application adapter. Three Cua-entered inputs, including an empty match, produced visible results matching protected call/reply evidence. Grant refusal, ordinary-evidence redaction, bus/process scope, persisted ownership, helper/monitor exit, restart retrieval, MCP artifact retrieval and CLI serial-pair queries passed. Terminating only the controlled fixture interrupted the original capture; a newly launched process required a fresh binding. The older GTK form with no session-bus connection was refused. Opt-out produced no IPC records. Completed Bench export preserved event references and screenshot pixels.

Build and reproduce with the configured VM and `CUA Fixture Form` available for
the negative check. Set `WORKFLOW_TEST_SPACE` to its registered Space ID first;
the verifier requires this explicit setting and has no host-specific default.

```sh
export WORKFLOW_TEST_SPACE="<registered-space-id>"
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/linux-example-dbus ./cmd/workflow
work/venv/bin/python scripts/verify_linux_dbus.py
WORKFLOW_TEST_BINARY="$PWD/work/linux-example-dbus" work/venv/bin/python scripts/verify_linux_recovery.py
WORKFLOW_TEST_GO="$PWD/work/tools/go/bin/go" GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go test -race ./...
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go vet ./...
```

The D-Bus verifier installs/validates its fixture with fixed Cua guest exec, uses product Cua actions for all input, terminates only that fixture for the process-exit check, and recreates it. It creates private service states under ignored `work/`. The recovery verifier also runs saved Linux accessibility Go and browser/Go regressions. Reports are `outputs/linux-dbus-checks.json`, `outputs/linux-dbus-tests.txt`, `outputs/linux-dbus-vet.txt`, `outputs/linux-recovery-checks.json` and `outputs/linux-go-checks.json`.

## Remaining boundaries

Only initially mapped unique connections of one exact process are covered. Later connections, child/helper processes, shared services, system-bus traffic and incoming calls addressed solely to well-known aliases may be absent. There is no claim of complete IPC, in-process function capture, original wire bytes or measured underlying bus loss. The controlled fixture's method/arguments are discoverable through protected evidence, but direct native business-API workflow execution, generic operation inference and authentication remain separate work. The existing saved Linux workflow mode still reads declared accessibility fields through Cua.
