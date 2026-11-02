# Android discovery to HTTP-only Go

An owned Android emulator can now provide the protected discovery and fresh outcome evidence for an agent-authored `http` / `broker` workflow. The compiled Go program calls owner-declared endpoints through the existing broker. Validation and routine execution do not start an Android capture, proxy collector or emulator. Cua remains the interaction owner during discovery and independent reference observations.

## Authority and evidence

The immutable environment requires `android_policy`, `android_http_capture`, `origins` and `http_rules`. The Android policy supplies the exact UI result selector and input echo. Each HTTP operation is an unauthenticated read-only GET; the existing broker enforces fixed endpoint, query constraints, budgets and response bounds. Execution origins must equal an explicitly captured origin, with only the configured emulator host-alias remap permitted. A captured `http://10.0.2.2:7345` origin can therefore support an explicitly declared `http://127.0.0.1:7345` execution endpoint when `emulator_host_alias=true`. The execution broker does not silently rewrite destinations.

Creation requires both `evidence.network` and `evidence.artifact` grants, plus the selected HTTP-operation grants. Each operation must reference a protected HTTP response whose method and endpoint match the declared rule. At least one final response must match the complete protected UI JSON outcome in the same capture and precede it. Intermediate operations must connect to that response through referenced exact-value dependency candidates; those links remain inferred (network-operation-discovery.md). A response from a different account, environment, capture or endpoint does not qualify. Creation accepts at most 64 evidence references. The product binds `http_outcome_policy_sha256` to the environment identity, app/device policy, APK, proxy/capture configuration, origins and HTTP rules.

Matching a captured response and UI result is a checked comparison, not proof that the app emitted the proxy request. Other local clients can reach the listener. This path never upgrades inferred timing or unknown app/process attribution to causal proof. It does not extract credentials or infer endpoint authority from captured content.

Validation requires 2–20 distinct inputs and separate completed captures started after version creation, distinct from discovery. Protected snapshots must satisfy the existing exact package/boot/APK/proxy binding and 15-minute freshness checks. The expected JSON must match the UI projection, and its echoed argument must match the requested input. Forged expected values, reused capture references and wrong input echoes are refused before HTTP dispatch. Compiled Go outputs are then compared against those protected expectations, with broker and execution audits retained.

Routine jobs, API/CLI/MCP calls and schedules use the existing asynchronous HTTP runner. HTTP-operation permissions and the immutable policy binding are rechecked. Reading discovery originals is not required for routine execution. Revoking the endpoint grant prevents subsequent dispatch.

## Current boundary

This path supports controlled local cleartext HTTP endpoints on the measured macOS execution host. The collector admits literal cleartext HTTP origins, while the existing broker permits loopback HTTP or public HTTPS; their current intersection is local HTTP. HTTPS discovery, Android authentication transfer, USB/remote discovery, app identity attribution, arbitrary endpoint inference, non-JSON outcomes and writes remain unsupported. Multi-step exact-value prerequisite candidates can now support admission; transformed prerequisites and generic causal inference remain unestablished.

The Go source is authored by an agent after inspecting evidence. `examples/androidhttp/workflow.go` reads the controlled catalog response, verifies the query and stock total, and emits structured JSON. It is not generated from a deterministic trace compiler.

## Reproduction and validation status

Build the candidate and run the verifier with the already provisioned pinned runtimes, network fixture APK and AVD seed:

```sh
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/workflow-android-http ./cmd/workflow
work/android/venv/bin/python scripts/verify_android_http_workflow.py
```

The verifier creates a private product service and owned AVD, performs Cua discovery and two fresh UI observations, then compares brokered Go, restarts the coordinator, exercises delegated API/CLI/MCP jobs and a one-shot schedule, checks revocation and runs the browser regression. It checks that no captures were created during HTTP validation or routine execution. Test-owned AVDs are removed only after verified terminal cleanup. The report is `outputs/android-http-workflow-checks.json`.

The public verifier passed thirteen checks. Cua discovery and two fresh reference cases admitted and validated the agent-authored Go program. Wrong results, wrong input echoes and reused outcome captures were refused before HTTP dispatch. Delegated execution after restart, CLI/MCP runs, a one-shot schedule and HTTP-operation revocation passed. Capture-count and closed-listener checks confirmed that HTTP validation and routine jobs did not start a device capture or collector. The real browser/Go regression passed and the owned test AVD was removed after verified cleanup. Contract tests also cover immutable authority, unsupported modes, separate grants, protected endpoint/body comparisons and event ordering.

The full Go race suite and vet passed. A separate final-build check reopened the saved private state with an invalid Cua command and no Android/network-helper runtime configuration. The saved job completed with exactly one declared GET, created no capture and returned the expected result. Five checks passed, including the MCP policy-binding schema. Reports: `outputs/android-http-workflow-tests.json` and `outputs/android-http-workflow-no-device.json`.
