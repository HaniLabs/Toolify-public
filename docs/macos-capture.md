# Account-scoped macOS native capture

The product API, MCP and CLI now support `kind:macos-native` capture through an existing trusted CuaDriver 0.37.0 app daemon. The controlled AppKit fixture passed 32 public checks, including actual window pixels/accessibility, native interaction, protected evidence, disconnect/restart, cleanup recovery and Bench export. Public macOS tasks now use protected exact accessibility outcomes and the existing operator console; see [macos-tasks.md](macos-tasks.md). Saved interactive Go now supports a declared input/button/JSON operation with protected validation and owned jobs/schedules; see [macos-workflows.md](macos-workflows.md). Authentication, Apple Events and function instrumentation remain unimplemented.

## Configuration and authority

Start the service with its existing settings plus an absolute socket selected by the server owner:

```sh
work/workflow serve --state .state --go "$PWD/work/tools/go/bin/go" \
  --cua "$PWD/work/venv/bin/cua-driver" \
  --native-socket "$HOME/Library/Caches/cua-driver/cua-driver.sock"
```

Omitting `--native-socket` disables native capture. The service never installs or launches the daemon, requests permissions, launches the target app, or accepts a socket/process/window override from capture callers. The configured daemon must already have usable grants. Admission checks actual pixels and accessibility, daemon socket peer/birth identity, app bundle/process birth identity and the unique configured window. `host.check.native_desktop_adapter` indicates configuration on a supported host; `app_daemon_permissions.capture_verified` remains false. That diagnostic checks the Driver's normal permission status, while capture separately verifies the explicitly configured daemon.

Create the immutable environment and account through owner API calls, equivalent CLI calls or MCP tools:

```json
{"operation":"environment.put","arguments":{"id":"mac-catalog","kind":"macos-native","macos":{"bundle_id":"org.workflow.NativeFixture","window_title":"Workflow Native Catalog"}}}
{"operation":"account.put","arguments":{"id":"mac-catalog","environment_id":"mac-catalog","principals":["agent"],"grants":{"agent":["capture.start","capture.action","capture.stop","capture.get","evidence.search","evidence.artifact"]}}}
```

One bundle may appear in only one environment in a service state directory; one account owns that environment. The global per-user desktop lease excludes other cooperating native captures, including captures in different service state directories. This is coordinator and evidence isolation, not an OS app sandbox, separate signed-in app accounts or exclusion of humans and external automation. The app remains shared host state. Browser, Android, Linux and workflow policy fields are rejected for this environment.

## Capture and evidence

`capture.start` returns a run ID and the admitted bundle/window/process binding. Captures last at most 30 minutes and permit 100 explicit actions, including snapshots, unless reserved by a task with its declared action budget. The existing account cancellation/revocation machinery drains their private sessions and proxies.

`capture.action` supports:

- `desktop_snapshot` with `arguments:{}`. It returns a snapshot ID, nodes with `element_token`, `truncated`, `elements_complete`, and protected UI/PNG references. Both completeness flags retain Driver meaning; they do not imply complete application coverage.
- `desktop_act` with `snapshot_id`, `ref` equal to an element token from the latest snapshot, `action` of `press` or `set_value`, and an optional `value`. There is no focus, coordinate, arbitrary tool or menu action. Each token is consumed by an action. The bounded window-node checks remain those of the internal adapter.

Both operations require `capture.action` and `evidence.artifact` grants because snapshots return unredacted native content directly. Ordinary evidence search contains metadata and references, not input text, native labels/values or pixels. UI trees, action arguments and screenshots are encrypted at rest. Artifact retrieval is separately account-scoped. Screenshot metadata binds the exact window, app PID and private Cua session. PNGs use the product's existing 4 MiB/20-million-pixel artifact limits; an oversized artifact fails the call rather than returning a valid token with incomplete evidence.

Action evidence distinguishes completion of a tool call from application outcome. A button can return `dispatched:true`, `effect:unverifiable`, `outcome_verified:false`. The service preserves that receipt and never retries the press. Read a fresh snapshot to establish the result. The public verifier independently observes the fixture's `blue` query and stock total 19 after the press.

`capture.stop` drains the private Cua session/proxy and leaves the app and daemon running. Account disconnect interrupts capture and preserves its terminal record. Reconnect enables explicit new capture; it does not replay previous actions. macOS tasks use the existing lifecycle and protected outcomes described in macos-tasks.md. Saved workflow/job/schedule operations require an owner-declared macos_policy. Authentication and write recovery operations fail explicitly; inspection/list operations remain available.

## Owner cleanup and restart

Restart marks active captures interrupted and retains daemon/proxy ownership privately. `capture.verify_cleanup` is owner-only and requires no active account work. It uses the [native recovery contract](macos-native-recovery.md): exact ownership, proxy/group absence and a global desktop lease, plus a durable no-dispatch/closure checkpoint or original-daemon absence. A dispatched session without a closure checkpoint still requires the original daemon to be gone. The endpoint never kills or restarts the shared daemon.

The service first persists a `capture.cleanup_observed` evidence event and an intermediate private receipt while holding the desktop lease. It then removes the matching global pending record and records `cleanup_verification` on the historical capture. The interrupted state and original cleanup error are retained. A disconnected account stays disconnected.

If interrupted after the intermediate receipt but before final state persistence, a retry rechecks process and checkpoint evidence. Tracked captures can also recover a missing pending record from the latest valid lifecycle checkpoint; file absence alone is never the proof. It will not remove another session's pending record. The real verifier simulates this exact file-update checkpoint in its private state after an actual coordinator crash/recovery; this checkpoint injection is distinct from the real process crash.

Automatic retention and explicit evidence deletion refuse runs with unresolved runtime cleanup. This protects intermediate recovery evidence for all adapters. After cleanup is verified, normal retention rules apply.

The tracked adapter now persists `prepared` before session tools, `dispatch-enabled` before admitting calls, and `closed` after verified session/proxy shutdown but before removing the pending record. Real process-crash tests cover preparation before pending-record creation, closure before removal, and the interval after removal but before terminal capture persistence. All three recovered without restarting the daemon or changing the fixture's app state. Checkpoint proofs distinguish no-dispatch, acknowledged closure and daemon absence; they never assert business outcome or replay work.

Missing ownership, malformed checkpoints, and ownership-only legacy captures with no pending record or prior receipt still fail closed. A crash before the first complete ownership checkpoint is not covered. Do not manually delete a pending record to bypass verification. Stopping a shared daemon for an uncertain dispatched session remains a separate owner decision because other clients may depend on it.

## Reproduction and observed scope

```sh
work/venv/bin/python scripts/setup_macos_fixture.py
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/workflow-macos-public ./cmd/workflow
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/verify-macos-recovery ./scripts/verify_macos_recovery
work/venv/bin/python scripts/verify_macos_capture.py
WORKFLOW_TEST_GO="$PWD/work/tools/go/bin/go" GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go test -race ./...
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go vet ./...
```

The verifier uses a separate app-launched daemon with a private socket and a private service state. It stops only its recorded test processes; the existing shared daemon and fixture app are retained. Proxy lifetime after coordinator death is observed, not assumed: the final public run saw it exit, then verified that the live daemon still blocked cleanup. Live-proxy refusal also has dedicated internal tests and the earlier real native recovery verifier. Initial verifier attempts incorrectly assumed a top-level permission field and a surviving proxy; those reports are retained separately and do not count as passes.

The final run exported 32 real events and six screenshots through the pinned upstream Bench recorder. All six images survived save/reload with identical pixels. This verifies the completed-trace bridge, not live streaming or macOS internal API tracing.

Reports: `outputs/macos-public-checks.json`, `outputs/macos-public-latest.png`, `outputs/macos-public-tests.txt`, `outputs/macos-public-vet.txt`, and `outputs/macos-public-linux-browser-regression.txt`.
