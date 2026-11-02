# Android process log collector

An immutable local Android environment can opt into `android_logcat_stream: true`. The product starts a separate read-only collector after the owned Cua emulator boot is verified and before returning the capture. Cua continues to own launch, UI observation, input and emulator lifetime. This collector implements the shared Go `Collector` interface and adds no arbitrary shell or interaction tool.

The pinned Cua ADB transport supplies bounded process and boot observations. It has no streaming interface, so the gap adapter launches exactly the workspace SDK's `adb -s <owned serial> logcat --pid=<observed PID> -v epoch -v usec -T 1`. The helper never starts an emulator or intentionally starts an ADB server. It verifies the emulator process executable path and the supplied boot identity, then observes the configured app's single main PID and Linux process start ticks. Missing or ambiguous PIDs suspend attachment. Process changes stop the prior stream and create a new process epoch, bounded to 16 attachments.

This is sampled attribution, not proof of process identity for every log line: checks occur roughly once per second plus ADB latency. App startup and restart gaps are expected. Main-only mode excludes helper processes. Explicit `android_logcat_helpers` selection enables bounded private-process capture with additional UID/cmdline checks; see [android-helpers.md](android-helpers.md). Shared system services remain excluded. A source epoch cutoff excludes the retained initial log line when it predates attachment. Device log-buffer loss remains unknown.

## Evidence and limits

- `android.stream.process.bound`, `.unbound` and `.unavailable` describe process epochs. Binding events retain a device epoch sample and the surrounding host send/receive timestamps.
- `android.stream.log` records device PID, thread ID, serial, boot identity, process start ticks, priority, hash and byte count. The namespace is explicitly Android device PID; the emulator's host PID is separate metadata.
- Log text remains in the encrypted artifact store. Ordinary search contains no message or tag text. Explicit `evidence.artifact` permission returns the protected text. UTF-8 replacement is used for undecodable bytes; this is not an exact binary log-buffer archive.
- Source device epoch is retained. `Clock.Normalized` is the host receipt time, with uncertainty `-1` and an explicit unsynchronized-clock basis. Log receipts inside a Cua call receive an explicitly inferred action-window link; buffering can make the association misleading. No precise cross-device clock mapping or action causality is claimed.
- The helper queue holds 128 messages; the host queue holds 256. Lifecycle/coverage frames drain reliably; log records can be omitted under pressure and omissions are counted. Admission is capped at 5,000 total collector events for log budgeting and 8 MiB of protected log text per capture. Frames and individual lines are bounded.
- Coverage reports known helper/host queue drops, parser/scope/budget exclusions, unexpected source exits and evidence-write failures separately. These counts do not establish how many records the device itself lost.

Stop drains the collector before closing the emulator. Unexpected helper exit or missing final coverage interrupts capture; the service never converts that into successful collector coverage. A collector teardown error joins the cleanup error and retains the environment fence. The helper watches its parent and stdin; forced host shutdown targets the collector process group, not the emulator's unrelated process group.

## Verification

```sh
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/workflow-android-stream ./cmd/workflow
work/android/venv/bin/python scripts/verify_android_stream.py
```

The verifier boots a private service and Cua emulator, navigates actual Settings UI, observes real app logs, and deliberately force-stops **only that owned test app** through Cua to test process reattachment. That fixture operation is outside the product tool surface. It then observes a new PID, validates encrypted artifact retrieval and metadata-only search, stops capture, and exports the completed trace through the pinned upstream Cua Bench recorder with pixel round-trip checks.

The output is `outputs/android-stream-checks.json`. Contract tests additionally exercise account isolation, scope rejection, storage admission budgets, queue omission accounting, drain/join behavior and missing-final-coverage refusal. These tests do not prove arbitrary Android apps, physical devices, arbitrary helpers, Perfetto, IPC tracing or lossless capture. Selected private helpers have their own controlled verifier in android-helpers.md.
