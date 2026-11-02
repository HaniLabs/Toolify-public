# Native macOS application and helper process evidence

A `macos-native` environment may opt into `host_processes: true`. The existing
macOS process collector starts after Cua binds the exact application/window and
before the capture is returned. It binds the kernel PID/birth identity from Cua's
native adapter and samples that current-user application and its descendants.
Cua remains responsible for interaction. This option grants no process control
and does not turn a shared host app into an isolated account environment.

```json
{
  "id": "catalog",
  "kind": "macos-native",
  "macos": {
    "bundle_id": "org.workflow.NativeProcessFixture",
    "window_title": "Workflow Native Catalog"
  },
  "host_processes": true
}
```

Omission disables the collector, including for existing native environments. The
configuration is immutable and owner-only. Browser collection retains its
existing behavior. Android and Linux Space targets reject this macOS host option.
`capabilities.host_processes` advertises bounds, and native capabilities identify
availability; actual kernel access and app identity are checked on capture start.

## Evidence and bounds

The schema is the existing `host.process.sample` / `host.process.absent` schema
in [host-process-capture.md](host-process-capture.md). Samples record PID, kernel
birth identity, sampled parent PID/identity, root PID/identity, kernel state and
the host collection interval. They contain no command line, executable path,
environment, memory, network or IPC payload. The same account-authorized evidence
queries, process filters, deletion, durable storage and Cua Bench export apply.

The collector checks the root identity before and after each kernel inventory.
It admits at most 64 processes through four descendant levels, samples once per
second and records at most 4096 events per capture. Parent epochs must precede
children. PID reuse cannot satisfy an older identity. Counts for omitted
processes describe observations rather than unique missing processes. Native Cua
action windows supply links marked `inferred`; sampled parentage and temporal
association do not prove that a UI action caused a helper, request or IPC call.
Apple Event calls do not currently supply these Cua action-window links.

`host.process.absent` means a previously admitted identity was not in a later
sample. It does not prove exit: reparenting, detachment and sampling gaps can also
explain absence. Shared services, other-user helpers and short-lived children
may be missing. The collector does not attach to arbitrary LaunchServices/XPC
services or infer application relationships from names or paths.

Native capture stop drains the collector before closing the owned Cua session
and folds its event counts, omissions and limitations into durable coverage.
The app and helpers remain running. A kernel inventory/store failure signals the
capture to stop and is retained as failed coverage. Event-budget exhaustion is
reported as partial coverage, not a claim of complete observation. No external
collector daemon is started, so coordinator exit does not leave a separate
process sampler behind. Existing Cua session-cleanup checkpoints and uncertainty
fences still apply independently.

## Reproduction

The separate controlled fixture performs catalog queries in a child process over
private pipes. The helper starts on lookup and remains alive for subsequent
queries; its `Stop helper` button closes the input pipe and waits for exit. Only
the fixture knows that IPC protocol; the process collector captures identity and
parentage, not the protocol or arguments.

```sh
work/venv/bin/python scripts/setup_macos_fixture.py --processes
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/workflow-native-processes ./cmd/workflow
WORKFLOW_TEST_BINARY="$PWD/work/workflow-native-processes" work/venv/bin/python scripts/verify_macos_workflows.py --processes
WORKFLOW_TEST_GO="$PWD/work/tools/go/bin/go" GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go test -race ./...
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go vet ./...
```

This uses the installed signed CuaDriver 0.37.0 daemon and its existing native
permissions. The default-disabled check additionally observes the previously
prepared disposable TextEdit document `Toolify Read Check.txt`; it makes no edits
to that document. The browser regression requires the documented catalog fixture
on port 7320. Each run starts a private product service and preserves the main
service, shared Cua daemon and fixture apps.

The verifier checks actual parent/birth identities, sampled helper absence,
inferred action links, process-filtered API/MCP access, foreign-account and
missing-grant refusal, opt-out, exact Cua Bench roundtrip, restart persistence and
saved-Go capture coverage. It also retains the existing native workflow checks:
three fresh UI/Go comparisons, held-out execution, scheduling, cancellation,
revocation and browser/Go regression. Reports use the `native-processes-` prefix.
Synthetic unit tests independently exercise admission bounds, stale parent
identities and action-window closure; a real kernel child-process test checks
failure notification and collector drain. This controlled native fixture does
not establish arbitrary production-app helper coverage, IPC semantics, targeted
function instrumentation or other-platform support.
