# Native macOS Cua adapter

Native macOS accessibility, exact-window screenshots and agent-authored Go interaction are now verified through the installed CuaDriver 0.37.0 app daemon. The internal adapter and Go harness are now complemented by public account-scoped capture and owner recovery through API/MCP/CLI; see macos-capture.md. Task takeover now integrates the owner console (macos-tasks.md), and saved interactive Go supports a declared input/button/JSON operation with protected admission, validation and owned jobs/schedules (macos-workflows.md). Authentication and broader native operations remain unavailable. `host.check.native_desktop_adapter` reports explicit server configuration, not successful live capture. The full project brief remains unfinished.

## Permission evidence

Native capture requires the necessary permissions to be available to the app-daemon identity. The read-only `host.check` reports permission status but does not prove that pixels can be captured; verify actual capture separately. If permission is needed, use the owner-authorized Cua permission flow and macOS consent controls. Do not edit the permissions database, reset grants, or bypass consent alerts. Host-specific permission state and grant history are omitted.

This applies to the installed app-daemon identity, not necessarily to the direct runtime used by browser capture. `host.check` remains a read-only diagnostic and does not itself verify pixels. Actual capture must be verified separately in the controlled environment.

## Binding and authority

`cua.StartNative` accepts an existing local daemon socket, a private session label, and an exact bundle ID/window title. It does not launch, quit or restart the app or daemon. A per-user OS lock serializes native desktop use across coordinator state directories. The private MCP proxy has its own process group. The adapter reads the existing Unix socket peer PID from the macOS kernel and binds the daemon kernel birth identity. Both daemon and proxy identities plus the session/socket are checkpointed through the caller's durable callback before any session tool call. A second private pending record under the user cache prevents a new coordinator from admitting native work after uncertain shutdown or a crash.

The adapter pins Driver 0.37.0, requires app-daemon permission attribution with the same PID as the socket peer, selects exactly one matching window, and verifies the process's kernel birth identity. Each operation rechecks the app's exact bundle ID through Cua and the window/process pair before and after the tool call. Every tool call also checks the socket peer and daemon birth identity before and after dispatch. A changed or unavailable daemon fences further calls. It refuses replacement processes and ambiguous or changed windows. Startup requires actual bound pixels and a structured native tree, not merely permission booleans.

Cua remains the interaction owner. The adapter exposes snapshots and fresh-token `press` / text-field `set_value`, with input bounds and no arbitrary tools, scripts, shell, pixel coordinates, menu invocation, file dialogs or OS-wide controls. Window-global menu bar rows returned by Driver are excluded from actionable nodes. A token must belong to the latest admitted snapshot, be enabled, lie within the captured window bounds, and support the requested action. The app and daemon are retained on close.

Snapshots retain `truncated` and `elements_complete` separately. The measured fixture returned `truncated:false` with `elements_complete:false`; no complete-tree claim is inferred. PNG bytes are decoded and their dimensions checked against Driver metadata. Screenshots and accessibility are sequential observations, not an atomic view of the app. External humans or other Cua clients can still act outside this coordinator's lease.

## Delivery is not outcome verification

Cua confirmed native text-field writes using value readback. It reported button AXPress as `effect:unverifiable`: the input was sent, but the application outcome was not established. The adapter preserves `dispatched`, `effect` and `outcome_verified` independently. It clears old tokens after every action, never retries a press, and requires a fresh snapshot before further action. A workflow must establish its actual result from new UI evidence. The initial verifier failed when it treated an unverified press as a terminal transport failure; that partial report is retained as `outputs/macos-native-first-attempt.json`.

Each call is bounded. Cancellation kills and joins only the private proxy group; it does not establish that a daemon-dispatched operation stopped. Missing session acknowledgement, proxy uncertainty, or canceled in-flight calls retain `NativeCleanupError` and the persistent pending record. Successful close requires acknowledgement that the exact session is inactive plus absence of the private proxy/group, then removes the pending record while holding the desktop lease. There is intentionally no automatic clearing or action replay. The owner recovery verifier now uses complete durable lifecycle checkpoints plus proxy/group absence, requiring original-daemon absence only for uncertain dispatched sessions; public account routing is now implemented in macos-capture.md. See [macOS recovery](macos-native-recovery.md). The verifier does not delete a fence merely because a new connection lists no sessions.

## Controlled Go validation

`examples/macos/app.swift` is an AppKit catalog fixture with a native text field, Lookup button and read-only result. `scripts/setup_macos_fixture.py` builds a private ad-hoc-signed app under `work/macos`, registers it with LaunchServices, and launches it through Cua. It preserves the app and uses build hashes to avoid overwriting an existing live build. This setup is separate from product behavior.

The first `scripts/verify_macos_native` run performed real native discovery, saved the observed controls and JSON result, and waited for the agent to author `examples/macos/workflow.go`. That Go source calls one host-declared interactive operation, checks the query and item totals, and returns structured output. It has no direct accessibility, filesystem, daemon or product API capability. Later verifier runs reuse this source as a regression example; there is no trace compiler.

The host operation uses Cua to set the query, press Lookup once and read fresh native result evidence. Three independently prepared UI cases are compared with actual sandboxed Go runs. A held-out query then runs the saved validated version. This is interactive Cua execution, not an application business API or evidence of Apple Events, native function instrumentation, generic authentication or production outcomes.

The real verifier checks desktop exclusivity, bound tree/pixels, global-menu exclusion, stale-token refusal, three fresh Go comparisons, held-out execution, protected artifact account scope, ordinary-evidence redaction, session/proxy drain, wrong-window refusal and app-state preservation after reattachment. Unit tests cover altered identity, malformed pixels, out-of-window/foreign/stale controls, checkpoint failure, missing session acknowledgement, persistent fencing and canceled-proxy joining. The public service does not yet perform these macOS validations for callers.

## Reproduction

Requires the configured CuaDriver app daemon, granted native capture permissions and Apple's Command Line Tools. Setup does not request permissions.

```sh
work/venv/bin/python scripts/setup_macos_fixture.py
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/verify-macos-native ./scripts/verify_macos_native
work/verify-macos-native
WORKFLOW_TEST_GO="$PWD/work/tools/go/bin/go" GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go test -race ./...
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go vet ./...
```

Protected evidence, ownership, source/build records and execution results are under the verifier's private `work/mac-native-*` state. User-facing results are `outputs/macos-native-checks.json`, `outputs/macos-native-discovery.json`, and `outputs/macos-native-latest.png`. The separate browser/Go and Chrome shutdown regression checks ensure the shared Cua client change preserves its existing direct-runtime path.

Screenshot review also caught clipped fixture output. The fixture now uses a wrapping native label, and the native verifier was rerun after rebuilding/relaunching only that controlled app. Its full JSON result is visible in `macos-native-latest.png`.
