# macOS unified logs, activities and signposts

An immutable macOS environment can opt into `macos_logs: true`. The service then takes bounded, process-filtered `OSLogStore` snapshots before admitting capture, every two seconds, and once during orderly stop. Cua continues to own all interaction. The collector is available only when the macOS service is built with cgo and Apple's Foundation/OSLog frameworks, and it refuses capture if the host denies local-store access. Apple's SDK documents admin-account permission for `OSLogStore.local()`; the program does not request elevation or change logging/privacy settings.

```json
{
  "id": "native-log-fixture",
  "kind": "macos-native",
  "macos": {
    "bundle_id": "org.workflow.NativeLogFixture",
    "window_title": "Workflow Native Catalog"
  },
  "macos_logs": true
}
```

The same optional collector accompanies captures owned by macOS tasks and saved interactive workflows. `macos_policy` is still required to run saved workflows. The logging option grants no additional UI or application operations. Existing environments are immutable; create a new environment for a separately bound app rather than changing an existing account's collection policy.

## Evidence and attribution

Events are `macos.unified.log`, `macos.unified.activity` and `macos.unified.signpost`. Each retains run, account, environment, Cua session, app PID/kernel birth identity, thread ID, source wall time and an encrypted canonical JSON artifact. Log/activity IDs and parent activity IDs, and signpost ID/type, are preserved as decimal strings where they are 64-bit identifiers. Signpost begin/end can be associated by process, ID, and the protected name; reuse of an ID is not proof of a unique business operation. OS activity parentage is source metadata, not proof that a Cua action caused an activity.

The host checks the exact current-user process identity before and after each snapshot. It also checks every decoded PID and timestamp against the requested capture interval. A changed or exited process discards that snapshot and fails observation; it never silently reattaches to another process. The scope is the entire bound process, so records may concern its other windows as well. Helpers and shared services are excluded.

`NSDate` timestamps are retained as epoch seconds and normalized to UTC. No clock-error bound is measured. Action links are explicitly inferred from source timestamps falling within coordinator call intervals. No timing link is promoted to causality. Host clock regression is refused; smaller errors, forward jumps and source precision remain limitations.

Messages, subsystem/category, formats, sender and signpost names are protected artifacts. Ordinary evidence returns numeric metadata, hashes and references. `evidence.artifact` requires the existing explicit account grant; the API/MCP/CLI return these three artifact types as JSON. Capture permission authorizes collection according to the owner-selected environment; it does not grant raw-artifact retrieval. The normal completed-trace Bench exporter preserves redacted events and references, not raw log payloads.

## Bounds, loss and lifecycle

- Each snapshot scans at most 4096 entries, retains at most 8 MiB of encoded entries, and omits individual entries over 32768 bytes. A three-second enumeration deadline is checked between entries. OS framework calls themselves cannot be forcibly interrupted, so this is not a hard latency or memory sandbox for the framework.
- Each capture retains at most 4096 log/activity/signpost events and 8 MiB of their encoded artifacts. The full capture interval is reread to admit delayed entries. Canonical payload hashes plus per-snapshot multiplicity avoid replaying identical snapshots while preserving multiple identical entries present together. Rotation, changing OS renderings and indistinguishable timestamp collisions can still create ambiguity.
- Missing counters ending in `observations` count occurrences during scans, including repeated sightings, not unique lost source events. Unsupported classes and unscoped boundary records are omitted and reported. Budget exhaustion marks partial coverage. OS-side buffering, disabled logging, retention, redacted private fields and loss remain unknown. Zero host drops does not mean complete logging.
- Stop joins the in-process polling goroutine and final snapshot before closing the Cua session and releasing its desktop lease. A collector error fails the capture, but does not falsely imply an external process requires cleanup. No observer child process is launched. A coordinator crash still uses the existing native Cua checkpoint/recovery rules; pending OS logs need not survive or be recovered.

This is snapshot polling, not a live `log stream` adapter. CLI streaming behavior can vary by runtime and host; this collector uses the public `OSLogStore.local()` interface to read controlled messages and signposts. This does not establish that CLI streaming is unavailable on every host.

## Reproduce

The setup creates a separate AppKit bundle; existing capture/workflow fixture binaries remain unchanged. The fixture deliberately emits public diagnostic strings and paired signposts around static catalog lookup. This is instrumented-fixture evidence, not automatic observation of every production app's internals.

```sh
work/venv/bin/python scripts/setup_macos_fixture.py --logs
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/workflow-macos-log ./cmd/workflow
work/venv/bin/python scripts/verify_macos_logs.py
WORKFLOW_TEST_BINARY="$PWD/work/workflow-macos-log" work/venv/bin/python scripts/verify_macos_workflows.py --logs
WORKFLOW_TEST_GO="$PWD/work/tools/go/bin/go" GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go test -race ./...
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go vet ./...
```

The controlled collector and saved-workflow checks cover changed-input Cua actions, signpost intervals, inferred links, source IDs/clocks, snapshot deduplication, raw-artifact permissions, account isolation, API/MCP/CLI, joined shutdown, native checkpoints, restart, opt-out and completed Bench roundtrip. Detailed owner-run check counts are omitted. Full race tests and vet passed; cgo-disabled refusal tests and Linux/Windows cross-builds also passed. Cross-builds do not establish runtime support on those hosts. The saved-workflow variant uses previously agent-authored Go, with the collector enabled, and checks a held-out lookup log alongside workflow validation/jobs/schedules/cancellation/revocation and the browser/Go regression. Unit checks cover malformed/out-of-scope entries, bounded retention, PID identity changes, real owned-process exit and unavailable-platform refusal.

Not implemented by this collector: universal OS/app traces, arbitrary function arguments or stacks, Apple Events, decoded network/IPC, helper-process attribution, platform-private logging enablement, or causal reconstruction.

Primary interfaces: [Apple OSLogStore](https://developer.apple.com/documentation/oslog/oslogstore), [OSLogEntrySignpost](https://developer.apple.com/documentation/oslog/oslogentrysignpost), [OSLogEntryActivity](https://developer.apple.com/documentation/oslog/oslogentryactivity), and the host SDK's OSLog headers.
