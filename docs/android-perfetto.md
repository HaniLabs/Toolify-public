# Bounded Android Perfetto evidence

`environment.put` accepts `android_perfetto_seconds` on an `android-emulator` environment. Zero (the default) disables it; 10–120 opts into one recording window beginning during capture startup. It can run alongside `android_logcat_stream`. Cua owns all UI interaction and the emulator. The private helper uses fixed ADB commands to record and read evidence on the bound device; there is no agent shell or arbitrary SQL interface.

The recording uses an 8 MiB ring buffer, `view` and `am` ATrace categories, the exact configured package, process metadata polling, and periodic incremental-state clearing. This is a window of emitted annotations, not general method interception or decoded IPC. The source trace includes device-wide framework activity and process metadata even when an app filter is configured. Opt-in therefore authorizes storing that protected device-wide trace. The decoded report selects only thread-track slices whose process cmdline exactly matches the configured package, excluding similarly named apps and package helper processes.

## Lifecycle and coverage

Readiness requires the device boot identity, emulator ownership, a checksum-pinned local processor and a live recorder PID/start-time/command identity. Stopping a capture closes the helper input, signals only the matched recorder, drains and analyzes its trace, joins the helper, then shuts down Cua. Normal duration expiry finishes the collector while leaving the Cua capture usable. Later actions are outside that trace window.

Failure to initialize, transfer, parse, bind, store, or finish the trace refuses successful coverage. Unexpected EOF cannot become a completed recording. A helper failure cancels its capture; teardown uncertainty retains the existing cleanup fence. The finite device recording also limits lifetime if a host process disappears. This does not establish a fully atomic recovery protocol across device/host crashes.

Coverage preserves unfinished slices, report row omissions, app-not-observed status and reported trace diagnostics. A successful recorder does not imply complete observation: ring-buffer overwrite, device-side losses, uninstrumented code and unobserved tracks remain possible. Absence of diagnostics is not proof that nothing was lost.

## Evidence and permissions

- `android.perfetto.chunk`: encrypted account-scoped raw binary, split into ordered chunks of at most 2 MiB, with a 12 MiB aggregate cap. `evidence.artifact` returns base64 `data` with MIME `application/octet-stream`.
- `android.perfetto.report`: encrypted JSON with source timestamps, process epochs, at most 2,000 app slices, diagnostics, clock snapshots and the raw trace hash. Artifact retrieval returns JSON `text`.
- Search results expose counts, package/device metadata and hashes, never slice names or raw binary. Both artifact kinds require explicit `evidence.artifact` permission and account scope.
- Events use the host emulator PID and retain boot/serial binding. Decoded rows label Android device PIDs and retain Perfetto UPIDs. Source nanosecond timestamps remain decimal strings; no host-wall normalization or causal action association is inferred from batch ingestion.

Cua action/UI events share the capture run and can be inspected with the recording. The exporter preserves event metadata and evidence references; it does not render or publish a Perfetto trace. Authorized binary reassembly and local Trace Processor analysis are separate from Bench image export.

## Setup and reproduction

Requires the existing macOS arm64 Cua Android setup. Install the pinned processor in this workspace:

```sh
python3 scripts/setup_perfetto.py
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/workflow-perfetto ./cmd/workflow
work/venv/bin/python scripts/verify_android_perfetto.py
```

The setup downloads only Perfetto v57.2 `mac-arm64/trace_processor_shell`, verifies SHA-256 `98a41b80e9f60da0373d64aff6455681f8c26b7c391ae5736324a5b11e3dacc2`, and writes inside `work/perfetto`. No automatic user-home installation or new Cua Python dependency is used. Device Perfetto comes from the configured Android image and its version is retained in the protected report.

The verifier uses the public capture API, real Cua Settings navigation, combined logcat/Perfetto shutdown, protected binary reassembly and independent reparse, cross-account refusal, completed Bench export and duration expiry followed by another Cua action. Reports belong in `outputs/android-perfetto-verification.json`; raw traces and service state stay in private `work/`.

## Measured scope

An initial experiment combining sched/binder kernel events with ATrace filled an 8 MiB discard buffer and lacked attributable Settings metadata. It is not accepted as successful capture. A lighter ATrace/process-metadata probe produced a 3,134,739-byte trace, Settings process metadata and app slices with no nonzero diagnostics from the selected loss/error query. The implemented collector uses that lighter configuration with explicit limits.

The first full product attempt passed early-stop capture, reassembly and reparse. Its second trace expired normally, but the post-window app check encountered a protected Android “System UI isn’t responding” dialog and correctly failed. That attempt is retained in the checks report; no cause is established from the dialog alone.

The fresh sequential rerun passed both early stop and automatic duration completion. Its protected 3,756,791-byte trace contained 2,136 matching app slices; the report retained 2,000 and counted the remainder. The duration run left Cua running and a subsequent Settings launch and fresh app snapshot succeeded. Both captures completed cleanly. The first-attempt system-dialog failure remains disclosed; the rerun does not establish its cause.

Only the owned local Android 14 emulator is covered. Physical devices, remote hosts, app helper processes, arbitrary instrumentation, decoded IPC payloads and cross-platform OS collectors remain unavailable or unverified.

References: [ATrace data source](https://perfetto.dev/docs/data-sources/atrace), [Perfetto recording CLI](https://perfetto.dev/docs/reference/perfetto-cli), [local Android recording](https://perfetto.dev/docs/getting-started/local-android-trace-recording).
