# Linux D-Bus application API workflows

The internal Spaces adapter can now call a host-selected D-Bus method through Cua guest exec. A real sandboxed agent-authored Go workflow used this adapter to retrieve the controlled GTK catalog through D-Bus and matched three fresh UI results plus a held-out result. This establishes transport feasibility and controlled saved-program execution. The public service now integrates immutable method policy, evidence-backed admission, protected UI validation and owned jobs; the public contract is described below. The broader goal is not complete.

## Authority and lifecycle

`spaces.DBusMethod` specifies one fixed well-known bus name, object path, interface and method. Its supported signature is one string argument and one string containing a JSON object or array. It bounds UTF-8 input to at most 4096 bytes, output to 64 KiB and a transport lifetime to at most 32 calls. A read-only assurance is required from trusted host configuration; D-Bus itself cannot establish that a method is free of side effects. Arbitrary signatures, commands, shell, destinations selected by the executable, authentication and mutations are not exposed.

`StartDBus` launches the fixed embedded helper through Cua CLI 0.7.0 streaming exec. It checkpoints the dedicated host process identity/group before sending configuration. The helper checks the exact guest boot/PID/start epoch, resolves the configured well-known name to a unique owner, and requires that owner's process to match the Cua-bound app. It checks owner and process identity again before and after every call, addresses the unique owner directly, and uses `NO_AUTO_START`. It does not follow a replacement owner or launch an app on demand.

Calls are serialized and bounded by host and guest deadlines. Invalid UTF-8, NULs, oversized arguments, unexpected reply identity/type, malformed JSON and exhausted budgets are refused. A timed-out/canceled call closes the transport; a late reply is not returned as success. Close waits for a final guest acknowledgement and host-client/group exit. Missing acknowledgement or forced teardown retains cleanup uncertainty. The owned app and Space persist.

This adapter reuses the existing native broker and macOS Go sandbox. The saved process receives only a per-run native capability and operation ID; it receives no guest address, Cua executable, shell access, or direct bus socket. The helper does receive the decoded reply before applying the output bound, so this is not a hard guest-memory quota. Platform permissions, a session-bus connection, Python Gio, and the existing local Space remain prerequisites.

## Measured execution

`scripts/verify_linux_dbus_runner` is a trusted controlled integration harness. It obtains exclusive Space ownership, starts the D-Bus evidence collector, performs a real Cua lookup, then saves the observed interface, path, member, string argument and visible JSON result to `outputs/linux-dbus-operation-discovery.json`. The initial run waited for the agent to author `examples/linuxdbus/workflow.go` after inspecting that evidence. Subsequent runs reuse the source as a regression fixture; there is no trace-to-Go compiler.

The Go source requests `catalog.lookup` through the native broker, checks that the returned query matches its input, and validates item quantities against the total. The harness independently prepares three changed UI cases using Cua, stores protected native observations, runs the Go program against the direct transport, and records exact comparisons. A fourth input executes in normal validated mode and matches another independent visible result. The broker callbacks themselves perform no UI operation. Cua remains necessary for attestation and validation; this is not proof of a headless or authenticated production integration.

The transport's live test also rejects out-of-bounds/NUL arguments, reserved bus authority and call-budget overflow. Unit tests cover wrong-owner replies, missing final drain, checkpoint failure, cancellation joining and policy bounds. The entire race suite and vet passed. The measured session used Ubuntu 24.04 arm64, embedded Driver 0.38.0 and the existing macOS host containment.

Before running the integration harness, set `WORKFLOW_TEST_SPACE` to the
registered Space ID for the controlled Linux test environment. The runner
refuses to start when this value is absent; it has no hard-coded host target.
Keep the placeholder quoted in the shell and replace it with your configured ID.

```sh
export WORKFLOW_TEST_SPACE="<registered-space-id>"
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/verify-linux-dbus-operation ./scripts/verify_linux_dbus_runner
work/verify-linux-dbus-operation
WORKFLOW_TEST_GO="$PWD/work/tools/go/bin/go" GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go test -race ./...
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go vet ./...
```

The `Workflow D-Bus Catalog` fixture must already be running; `scripts/verify_linux_dbus.py` provides its controlled setup. The harness preserves the app and VM, checkpoints its private ownership under ignored `work/`, encrypts captured UI/IPC/operation artifacts, and writes the summary to `outputs/linux-dbus-operation-checks.json`. `public_product_integration: false` is intentional. It describes the earlier adapter-only experiment; the subsequent public implementation has its own verifier below.

## Public policy and lifecycle

The public service now accepts Linux `application-api` / `native` workflows when the immutable environment includes `linux_dbus: true`, one `native_operations` ID, and a matching `dbus_policy`. The policy declares the broker operation ID, its single string argument key, the fixed method above, and the exact accessible name/role of a UI field containing the JSON outcome. A version stores `native_policy_sha256`; supplying a different hash is refused. The owner assertion about read-only semantics is required and remains an assertion, not a guarantee supplied by D-Bus.

```json
{
  "dbus_policy": {
    "operation": "catalog.lookup",
    "argument": "query",
    "method": {
      "bus_name": "org.workflow.EvidenceFixture",
      "object_path": "/org/workflow/EvidenceFixture",
      "interface": "org.workflow.EvidenceFixture",
      "member": "Lookup",
      "read_only_assurance": "Controlled fixture source only reads the catalog.",
      "max_input_bytes": 200,
      "max_output_bytes": 65536,
      "max_calls": 1
    },
    "outcome": {"name": "Result", "role": "text_field"}
  },
  "native_operations": ["catalog.lookup"],
  "linux_dbus": true
}
```

Creation requires an account-scoped protected `linux.dbus.message` from a completed capture in this environment. The observed call must match the declared well-known destination, path, interface, member and string signature. Delegated callers need both ordinary workflow grants and the declared native-operation grant; discovery admission and validation additionally require `evidence.artifact`. A UI snapshot alone cannot establish the method. This admission does not infer operation semantics or verify an app's production identity.

Validation accepts 2–20 distinct inputs. Each case supplies `input`, `expected`, and `outcome_evidence` pointing to a successful `desktop_snapshot` action. The UI capture must be completed, start after version creation, differ from every cited discovery run, and have no unresolved cleanup. The protected snapshot must be less than 15 minutes old and retain matching action, window, process and boot provenance. The exact configured UI field must be unique, visible within the existing accessibility bounds, and contain a JSON object or array; existing field limits cap its text at 4096 bytes. The caller's expected JSON must match that protected value. Protected-value/reply comparisons preserve numeric text; object key order is ignored, while different numeric spellings remain distinct. The current generic API argument decoder uses float64 before constructing validation cases, so very large numeric expected values can be rounded and refused against their protected originals; full large-number request fidelity across API/MCP/CLI remains work. String arguments are unaffected.

The service then owns a fresh exclusive Space capture, requires the same process/window epoch, and runs the saved Go for each case. Each output must match both its independent UI outcome and the last attested D-Bus reply. Promotion happens only after all cases pass and the capture drains successfully, with account revision/authority rechecked. Fresh captured UI values are comparison evidence, not a claim about the UI's current state or proof against later dataset changes. Each Go execution has its declared call budget; the shared validation transport also has a total 32-call limit.

Routine and scheduled jobs recheck authority, obtain their own capture reservation, and invoke the method without Cua UI input. Normal Go output must still match the last attested reply, so a saved program cannot substitute invented output after making a token API call. Arguments and decoded replies are encrypted in `linux.dbus.operation`; ordinary evidence contains scope, policy hash, size and digest. Jobs expose native audit reports and protected evidence references. API, MCP and CLI share this service boundary. Cancellation and revocation drain the broker, guest helper, observer and MCP connection before releasing the Space; uncertain teardown retains a cleanup fence. The app and VM are preserved. No automatic replay is introduced.

The configured policy supports one string-to-JSON read in one existing app process. It does not provide arbitrary signatures, multiple operations/aggregation, automatic discovery, native credentials, writes, system-bus calls, helper-owned services, or Windows/macOS application adapters. The Go sandbox remains on the tested macOS host; this does not establish Linux-host execution isolation.

The public verifier uses `scripts/verify_linux_native.py` and writes `outputs/linux-native-checks.json`. Build with `go build -o work/linux-example-native ./cmd/workflow`, ensure the controlled D-Bus fixture is running, and invoke the verifier with `work/venv/bin/python`. Its private service state is under ignored `work/`; it retains the app/VM and restores client environment variables on exit. The earlier `linux-dbus-operation-checks.json` remains a historical adapter-only report and is not rewritten to claim public integration.

## Public verification results

The public verifier passed 18 checks on the controlled GTK fixture: exact discovery/policy binding, required artifact and native grants, forged expected-value and discovery-reuse refusal, three fresh Cua/Go comparisons, held-out execution after restart, protected direct-call audits with no routine Cua action, MCP execution/CLI retrieval, scheduled execution, invalid-input failure, reserved-capture enforcement, live cancellation and revocation with app preservation. A deliberately modified saved program passed its honest validation cases but invented a later result; the routine job failed because its output differed from the attested reply. This negative fixture is separate from the unchanged agent-authored example.

The first verifier attempt stopped during revocation because its delegated observer lacked `capture.get`; the service correctly denied that inspection. The verifier now uses the owner for lifecycle inspection. Its partial report is retained as `outputs/linux-native-first-attempt.json`; it is not counted as a passing run.

Full race tests and vet passed. The candidate also passed the existing Linux crash cleanup (16 checks), saved accessibility workflows (16 checks), and real Cua browser/broker Go regression. Those are separate compatibility checks, not evidence for new D-Bus semantics.
