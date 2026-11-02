# Declared macOS application-API workflows

The public API, MCP and CLI now support saved Go using one owner-declared, local Apple Event method. This is distinct from `macos_policy` interactive Go: Cua supplies discovery/validation observations and owns the native environment, while the host sends the declared API operation through the supervised transport. The same environment cannot declare both policies.

## Policy and authority

Create a `macos-native` environment with an exact existing bundle/window, one `native_operations` ID and `appleevent_policy`:

```json
{
  "id": "macos-appleevent-fixture",
  "kind": "macos-native",
  "macos": {"bundle_id":"org.workflow.NativeAppleEventFixture","window_title":"Workflow Native Catalog"},
  "native_operations": ["macos.catalog.lookup"],
  "appleevent_policy": {
    "operation":"macos.catalog.lookup",
    "argument":"query",
    "method": {
      "event_class":"WFLW", "event_id":"look",
      "max_input_bytes":200, "max_reply_bytes":65536,
      "read_only_assurance":"This controlled method only reads a static catalog; it does not change UI, files or catalog state."
    },
    "outcome":{"name":"Result","role":"AXStaticText"},
    "outcome_argument":"query"
  }
}
```

Environment declarations are immutable. Native authority hashes bind the environment ID, exact Cua target and entire method/outcome policy. A workflow requires `mode: application-api`, `transport: native`, `read_only: true`, no authentication/origins, and exactly the configured operation. Each Go run permits one call; standalone discovery captures permit at most 32. Input is one bounded UTF-8 string; accepted replies are JSON objects containing the declared string argument echo, with a maximum of 64 KiB.

Delegated callers need the relevant API grants **and** the operation in their account's `native_operations` map. `macos.api.call`, creation and validation also require `evidence.artifact`. Routine jobs can return their authorized business result without granting raw evidence access. Native grants do not grant Cua capture controls. Owner assertions describe intended business effects; they cannot prove arbitrary app implementations are read-only. Authenticated native accounts, scripts, consequential operations, passive Apple Event interception and general native API discovery are not supplied by this feature.

## Permission setup

The service never prompts for Automation permission. First acquire a real Cua binding through `capture.start`, then stop that capture. Prepare a JSON file containing `target` (the binding's `pid`, `process_identity`, `bundle_id`) and the declared `method`. Run the local foreground command from the same trusted host/application context as the service:

```sh
work/workflow appleevent-permission < work/permission-request.json
# Only when the local owner explicitly chooses to request consent:
work/workflow appleevent-permission --request < work/permission-request.json
```

Neither command sends an application operation or holds a product account/Cua lease. The explicit request may wait for local macOS approval; the non-prompting OS check can also wait on an unresponsive target. Routine service calls use the bounded worker instead. A grant from another executable/host context is not assumed to transfer: `macos.api.call` checks again. This CLI is local setup, not a remotely callable or delegatable prompt mechanism.

## Discovery, validation and saved execution

1. Use authorized `capture.start` and Cua `capture.action` to exercise the real UI and capture its JSON outcome.
2. Within the same standalone capture, call `macos.api.call` with `run_id` and `input: {"query":"blue"}`. It uses only the declared target/method. Capture a final UI snapshot and stop cleanly.
3. Author Go from the protected evidence. Cite both the final UI outcome reference and the successful API reply reference in `workflow.create`. The service independently compares their protected JSON and binding. Timing proximity is not asserted as causal evidence.
4. Build the version, then gather 2..20 distinct fresh UI cases in distinct completed captures started after version creation. Observations must be under 15 minutes old, separate from discovery, and match the same app process/window. Pass each input, expected JSON and `outcome_evidence` to `workflow.validate`.
5. Each comparison owns a separate Cua capture. Saved Go uses the supervised native broker; its output must equal the attested reply and protected UI expectation. Validation is committed only after worker/Cua cleanup and account-revision checks.
6. The owner may `workflow.promote` the validated version. `workflow.run` and schedules use the same authority, exact app binding, broker and owned capture lifecycle. API, MCP and CLI share the service operations. No model call is required for normal execution.

`macos.appleevent.intent` is persisted before starting a worker. `macos.appleevent.operation` stores encrypted arguments/receipt/result; ordinary metadata has hashes, call ID, policy hash and explicit dispatch/closure status. Protected artifact retrieval requires the account artifact grant. A failed or uncertain API attempt prevents further API calls in that capture; Cua observation remains available to inspect the outcome. The service does not automatically retry.

Worker PID and kernel birth identity are committed before any request reaches it. Normal completion persists verified worker exit. An interrupted pending worker keeps cleanup unresolved across restart, including if a separate Cua closure receipt exists. Owner cleanup first verifies that worker instance has exited, then applies the existing Cua cleanup proof; it never kills the shared daemon, replays an operation, or treats worker exit as target-handler quiescence. A crash with an unresolved live-daemon Cua session still has the existing recovery limitation described in macos-capture.md.

## Verification and boundaries

`outputs/macos-appleevent-product-checks.json` records public-interface checks for scoped grants, protected matching discovery, immutable binding, fresh Go comparisons, promotion, restart, held-out execution, API/MCP/CLI, schedules, bounds, reservation, cancellation with protected uncertain-dispatch evidence, revocation and app identity. The verifier also runs the real browser/Go regression.

`outputs/macos-appleevent-crash-checks.json` covers real coordinator deaths after the worker ownership checkpoint and after a real reply but before the closure checkpoint. These tests intentionally close the owned Cua session before the crash to isolate worker-journal recovery; they do not establish automatic recovery of a live-daemon session. They preserve the interrupted capture, refuse new work until owner verification, observe worker exit and leave the shared daemon unchanged.

```sh
work/venv/bin/python scripts/setup_macos_fixture.py --appleevents
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/workflow-appleevent-product ./cmd/workflow
work/venv/bin/python scripts/verify_macos_appleevents.py
WORKFLOW_TEST_APPLE_CRASH=1 WORKFLOW_TEST_GO="$PWD/work/tools/go/bin/go" GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go test -race ./internal/service -run '^TestAppleWorkerRealJournalCrashRecovery$' -count=1 -timeout=3m
WORKFLOW_TEST_GO="$PWD/work/tools/go/bin/go" GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go test -race ./...
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go vet ./...
```

See macos-appleevents.md for transport tests, descriptor/input bounds, requested reply timeout, independent worker lifetime, and unknown target-side outcome after cancellation. Controlled catalog evidence does not establish arbitrary app semantics, production authentication, full memory isolation, or other operating-system support.
