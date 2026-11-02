# Saved macOS interactive Go workflows

The product can admit, build, validate and run agent-authored Go against one owner-declared macOS UI operation. It uses Cua for interaction and the existing macOS sandbox plus the interactive broker for the saved executable. Jobs and schedules retain the account policy and operation grant. This is interactive execution through Accessibility, not an application API or a trace-to-code compiler.

The AppKit catalog source in `examples/macos/workflow.go` was previously authored from real native discovery. The public verifier reuses it unchanged as a regression workload. It accepts a query, invokes the declared operation once, checks the result contract, and emits JSON. Routine execution does not invoke an authoring model.

## Owner configuration

A `macos-native` environment retains its exact `macos.bundle_id` and `macos.window_title`. Add immutable `macos_policy` when creating the environment:

```json
{
  "operation": "macos.catalog.lookup",
  "argument": "query",
  "input": {"name": "Search products", "role": "AXTextField"},
  "submit": {"name": "Lookup", "role": "AXButton"},
  "outcome": {"name": "Result", "role": "AXStaticText"},
  "outcome_argument": "query",
  "max_input_bytes": 200,
  "max_calls": 1,
  "read_only_assurance": "This controlled catalog button only filters static catalog data and updates its displayed result."
}
```

For the JSON form, the three selectors must be distinct, exact AX labels and roles. The input must be a text field or text area and submission must be a button. The declared operation accepts exactly one string argument, bounded to 1..4096 configured bytes, and permits 1..4 broker calls per Go run. The result is a JSON object in the selected accessibility string, up to 64 KiB, with a declared top-level string that echoes the argument.

`read_only_assurance` is a trusted owner assertion about application effects. The coordinator cannot infer that pressing an arbitrary button is harmless. This path supports controlled read operations; it does not implement native transaction approval or reconciliation. The app is shared host state and is not an isolated authenticated account profile.

Grant the agent the required workflow API operations and the declared ID under `interactive_operations`. Creation and validation additionally require `evidence.artifact`, because they inspect protected discovery and outcome content. Routine execution needs the selected operation grant, without granting arbitrary native capture tools or raw artifact access. The console permission catalog includes the configured operation.

## Evidence, validation and execution

1. Discover the operation through ordinary Cua capture. Finish with an exact-window snapshot showing the configured input, button and JSON result, then stop the capture cleanly. Reference that successful snapshot action in the workflow's `evidence`.
2. Create a `mode:interactive`, `transport:cua`, `read_only:true` workflow with the single configured operation ID. The coordinator binds the version to the environment and complete policy hash. Other modes, arbitrary operations and authentication are refused.
3. After version creation, collect 2..20 distinct input outcomes in separate completed captures. Each outcome must be the capture's final observation, no older than 15 minutes, from the same exact app process/window, and distinct from discovery. Caller-supplied expected results must equal the protected observed JSON.
4. Validation starts a fresh Cua session for each comparison, runs Go through the broker, independently re-observes the result and closes that session before accepting the comparison. All comparisons must pass and retain unchanged account authority before promotion.
5. API/MCP/CLI runs and schedules start an owned capture, execute the sandboxed saved binary, verify its output against both the operation result and another fresh protected snapshot, then drain the session/proxy before reporting completion.

Every operation observes the configured input, applies its value once, observes the input and button again, checks the value still matches, and presses once. It then observes the result until the declared argument echo matches, for at most five result observations. Each snapshot can retry up to five times if Cua marks it truncated. A control must be uniquely selected, enabled and inside the configured window. The adapter still rechecks process/window identity around Cua calls. A press receipt never becomes proof of its effect; only subsequent observations establish the configured result. Mutation errors are returned without automatic replay.

Protected capture events link the UI calls, snapshots and PNG artifacts. Workflow results and validation records retain interactive broker audits and evidence references. The policy grants no caller-chosen targets, shell, direct network access or coordinates. Cua snapshots/pixels are sequential and `elements_complete:false` remains explicit; the configured predicate is not a universal completeness or causal claim. The 100-action capture budget and 30-minute capture deadline still bound each workflow session; exhaustion fails instead of bypassing the budget.

A workflow reservation prevents direct capture actions from stealing its session, including owner capture calls. Cancellation and revocation join teardown, preserve the app/daemon, and keep unresolved cleanup fenced. Revocation also disables the principal's pending schedules. Interrupted work is not automatically retried; owner cleanup verification establishes only session safety, not action success. Native sign-in takeover and consequential write recovery remain unavailable.

## Reproduction

With the configured signed CuaDriver 0.37.0 app daemon, existing grants and the running AppKit fixture (the default `scripts/setup_macos_fixture.py`):

```sh
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/workflow-macos-go ./cmd/workflow
work/venv/bin/python scripts/verify_macos_workflows.py
WORKFLOW_TEST_GO="$PWD/work/tools/go/bin/go" GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go test -race ./...
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go vet ./...
```

The verifier passed 21 checks using a private service. Its checks cover protected discovery admission, policy and permission refusals, forged/duplicate validation cases, three changed inputs including an empty result, distinct validation sessions and closure checkpoints, held-out execution after restart, API/MCP/CLI, scheduling, input limits, live capture reservation, cancellation, revocation and preserved app binding. It also runs the existing browser/Go regression.

Remaining work includes broader native operation shapes, visual/list outcomes, production app interoperability, application authentication/isolation, instrumentation and consequential operations. The separately documented Apple Event adapter handles one declared application API; the field projection below extends interactive outcomes beyond displayed JSON. Cross-compilation does not establish native runtime support on other hosts.

## Installed fixture example

`work/venv/bin/python scripts/setup_macos_fixture.py --workflow` builds and launches a separate controlled bundle, `org.workflow.NativeWorkflowFixture`, for a saved-workflow example. Its source is the same AppKit catalog; only its bundle/executable identity and private build directory differ. This permits a new immutable environment with `macos_policy` while the capture/task fixture remains independently addressable. Setup uses Cua to launch it and does not change permissions.

## Ordinary accessibility text outcomes

An owner can replace `outcome` with `outcome_fields` in the immutable `macos_policy`. The operation still edits one input and presses one declared button, but its output object is assembled from distinct static text controls rather than requiring the application to display JSON:

```json
{
  "outcome_fields": {
    "query": {"name": "Matched query", "role": "AXStaticText", "type": "text"},
    "item_count": {"name": "Matching products", "role": "AXStaticText", "type": "integer"},
    "total_stock": {"name": "Total stock", "role": "AXStaticText", "type": "integer"}
  },
  "outcome_argument": "query"
}
```

This fragment replaces only the outcome declaration; the operation, input, submit, limits and read-only assurance remain required. JSON `outcome` and `outcome_fields` are mutually exclusive. There must be 1..16 fields with distinct exact selectors, all with role `AXStaticText`. The argument echo must be a separate text result field, not the editable input. The complete field policy participates in the saved workflow authority hash. Existing JSON policies retain their serialized authority binding.

Text is preserved exactly and must be valid UTF-8 without NUL, at most 4096 bytes per field. Integers must be canonical base-10 strings in the exact JSON integer range ±9007199254740991; whitespace, separators, unit suffixes, decimal notation, leading zeros and a leading plus sign are refused. The serialized output is capped at 64 KiB. Missing, ambiguous, off-window or truncated observations fail, including off-window duplicates. Discovery, validation, routine execution and final independent comparison use the same protected projection. A workflow still cannot choose arbitrary controls at runtime.

The fields must be available in the pinned Cua accessibility snapshot. An actual first probe omitted non-selectable AppKit labels; the separate fixture now uses selectable ordinary labels, like the earlier JSON fixture. This is a measured accessibility coverage boundary, not proof that every visible native label is readable. The fields share one fresh snapshot, but AX traversal is sequential; the projection does not establish atomic application state or causal relationships among arbitrary labels.

Reproduce the separate controlled fixture and discovery with:

```sh
work/venv/bin/python scripts/setup_macos_fixture.py --text-outcomes
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/workflow-macos-fields ./cmd/workflow
WORKFLOW_TEST_BINARY="$PWD/work/workflow-macos-fields" work/venv/bin/python scripts/verify_macos_workflows.py --text-outcomes --discover-only
WORKFLOW_TEST_BINARY="$PWD/work/workflow-macos-fields" work/venv/bin/python scripts/verify_macos_workflows.py --text-outcomes
```

The fixture has a separate bundle identity and leaves existing native fixtures intact. `examples/macostext/workflow.go` was authored after a real Cua observation of `blue` yielding two products and stock 19; the lifecycle harness reuses it as a regression workload. A failed or pending result is not passing evidence.

The native text workflow was checked with 21 lifecycle cases and the existing JSON workflow with 21 lifecycle cases, including fresh browser regressions. Full race/vet gates passed. A read-only compatibility check covered an existing JSON workflow. Startup-configuration smoke checks and deployment checks were also performed. These checks do not establish production application interoperability or support beyond the tested host.

For workflows that only read existing native text or window labels, use the separate [macOS accessibility read policy](macos-read.md). That path requires no input/button pair and exposes only `desktop.read`.
