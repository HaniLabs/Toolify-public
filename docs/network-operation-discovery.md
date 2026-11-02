# Protected proxy operation discovery

`operations.network.discover(account_id, run_id)` analyzes selected HTTP proxy originals through the same API, CLI and MCP surface as other evidence tools. It requires both its own operation grant and `evidence.network`. Neither the default reader grant, ordinary `operations.discover`, nor screenshot/artifact permission grants this access. The existing CDP analyzer continues to use ordinary redacted evidence only.

The network analyzer returns candidate methods/endpoints, observed query and JSON-body fields, occurrence/type/distinct counts, and inferred exact-value dependencies. It returns no query/body value examples and never examines headers. Known sensitive keys and bearer strings are redacted before analysis. Endpoint paths and field names can still contain private information; this is an explicitly authorized original-reading tool, not a guarantee that arbitrary content is secret-free.

Each dependency records source and target operations, JSON Pointers and the actual flow references. The request, response and body references can be identical because a proxy flow records the complete exchange in one protected artifact. Matching requires the same account, environment, run and listener, unique flow IDs, successful captured JSON responses, and host-wall response completion before the target request started. Unknown or inconsistent scope/clock records and reused IDs are excluded. Receipt ordering is not substituted for source ordering.

Only exact non-redacted strings of 8–256 bytes are linked. Numbers, short IDs, transformed values, headers, omitted/non-JSON/compressed bodies and cross-run relationships are not linked. Multiple plausible producers remain candidates. Shared local clients, clock jumps and buffering mean these links do not establish causality or app/device/process identity. They grant no endpoint authority and generate no code.

## Bounds and coverage

The service reads at most 256 flow originals and 8 MiB, with context cancellation and account-scoped artifact reads. A single frame is limited to 400,000 bytes and captured bodies to 64 KiB. Analysis admits at most 64 operations, 64 fields per operation, 16 evidence references and action IDs per operation, 8,192 response fields and 16 sources per matched value, 64 dependencies and eight evidence matches per dependency. JSON traversal retains the existing depth-six, 512-node, 128-leaf, 64-member and eight-array-element bounds.

The response includes omissions/truncation, current capture state and coverage. A running capture provides a bounded best-effort view; stop it to drain pending flow evidence. Absence of a relationship does not establish independence or completeness.

## Multi-step Android HTTP workflows

Android HTTP workflow admission now accepts intermediate responses along a referenced inferred dependency path to a protected response that matches a completed UI outcome. Every selected operation must have a qualifying flow on such a path. An unrelated intermediate exchange cannot satisfy admission merely because it occurred during the capture. All endpoint grants, exact origin/alias rules, immutable outcome/operation policy, protected input/result checks and fresh independent validation remain required.

Admission does not prove that each intermediate operation is causally necessary. The agent must inspect the candidates, author code and validate the resulting workflow. For the controlled fixture, the agent-authored program obtains a new selection ID on every run and uses it for the result request. The fixture can expire old IDs without affecting a correctly authored future run. General transformed prerequisites, authenticated dependencies and multi-effect writes remain unsupported.

## Reproduction

```sh
work/android/venv/bin/python scripts/build_android_chain_fixture.py
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/workflow-network-discovery ./cmd/workflow
work/android/venv/bin/python scripts/verify_network_discovery.py
```

The test uses the existing pinned SDK/runtime/AVD seed, a distinct signed local fixture APK and a private service. It records two changed-input Cua runs, analyzes real proxy dependency evidence, validates agent-authored Go against two fresh UI outcomes, expires previously issued identifiers, and checks delegated execution after restart, CLI/MCP, scheduling, permissions and browser regression. Originals remain encrypted in private test state. All eighteen public runtime checks passed. Two distinct observed selection IDs established two inferred source/target matches across changed Cua inputs. Two fresh Android outcomes matched the multi-step Go program, including an empty result. Recorded IDs returned HTTP 410 after explicit fixture expiry; delegated execution after restart obtained a fresh ID and completed. API/CLI/MCP analysis, explicit grants and revocation, saved execution, a one-shot schedule, no-device-capture checks and the real browser regression passed. A separate reference audit resolved all four dependency references to actual same-account/run HTTP flow events. Unit contracts cover scope, clocks, duplicate IDs, permissions, intermediate path admission and bounds, including missing originals. Reports are written to `outputs/network-discovery-checks.json`.

The full Go race suite and vet passed. A separate final-build check completed the saved two-step job with an invalid Cua command and no Android/network-helper runtime configured, observing exactly one select and one result GET and no capture. See `outputs/network-discovery-tests.json` and `outputs/network-discovery-no-device.json`.
