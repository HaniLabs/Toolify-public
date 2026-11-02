# Hybrid Cua and HTTP workflows

The product API, CLI and MCP support `mode: hybrid`, `transport: hybrid`, with a distinct internal `RunHybrid` entry point. An agent-authored Go program can prepare application/session state through declared Cua actions and then invoke fixed read-only HTTP operations. The combined runtime has been exercised with real Cua and compiled Go against the controlled preparation fixture. Product admission binds the immutable environment UI policy, HTTP rules and origins into `hybrid_policy_sha256`. Delegated callers need both `interactive_operations` and `http_operations` grants. Both families are rechecked for validation, jobs, schedules and continuation.

## Authority and containment

The trusted host constructs `internal/hybrid.Runtime` from an immutable copy of a Cua page/control policy, fixed read-only HTTP rules, a Cua invocation binding, a verified-credential callback when needed, and an HTTP evidence recorder. The existing interactive adapter supplies fresh semantic controls and bounded visible text. The existing HTTP broker supplies fixed method/path/origin, query restrictions, network policy, response limits, credential-origin checks, redirect refusal and known-cookie-value scrubbing. No replacement interaction framework is introduced.

The combined broker exports one ephemeral URL/token to the saved process through `WORKFLOW_HYBRID_URL` and `WORKFLOW_HYBRID_TOKEN`. Go submits `{operation, arguments}` requests. Cua arguments follow the existing interactive contract; HTTP arguments contain only `query`. Saved code cannot supply URLs, headers, cookies, request bodies or alternate Cua tool bindings. Browser-prefixed IDs are reserved for the Cua adapter. Both Cua and HTTP operations must be selected, and a successful hybrid execution must actually invoke both families successfully.

HTTP credentials are requested from the host immediately before each authenticated HTTP invocation. The callback must verify the current owned browser/account and honor cancellation; the adapter does not manufacture that verification. Each call uses a private single-use HTTP broker whose capability is never supplied to saved Go. Cumulative counters live outside those private brokers, so fresh credentials do not reset budgets. Limits are 32 HTTP attempts per runtime, each rule's declared call count, at most 512 KiB per HTTP body, and the existing combined operation broker's serial/call limits. An origin mismatch or unavailable verified credentials refuses execution. An HTTP non-2xx response fails the combined operation, even if source code would otherwise ignore it.

Linux saved Go can use the same combined broker through the private Unix socket
provided in `WORKFLOW_BROKER_SOCKET`; the agent-authored hybrid catalog example
selects that transport explicitly. The Linux real-runtime verification and
scoped-cookie recovery path are documented in [linux-hybrid.md](linux-hybrid.md).

The macOS sandbox admits only the combined broker port. It withholds direct site networking, the product API, Cua process/session identities, session JSON, other broker tokens, host files and subprocesses. Actual Go sandbox checks exercise those boundaries, token scrubbing and callback cancellation/joining. `hybrid` and `hybrid_evidence` fields retain the combined operation report and provenance; trusted validation protects their referenced runs. HTTP-only validation cannot import hybrid audit claims. The coordinator compares outcomes before promotion and again after each successful routine run.

A read-only UI policy is an owner assertion about application effects, not proof of website semantics. Browser URL checks are not a network firewall. Arbitrary free-text secrets, production identity-provider behavior, non-browser APIs and consequential mixed workflows are not established by this runtime.

## Controlled preparation dependency

`examples/hybridcatalog/server.py` runs separately on port 7323. It reuses the catalog fixture's login/identity behavior. Searching its `/hybrid` page selects a query in the authenticated session's temporary view state and displays its catalog result. A declared GET to `/private/prepared-catalog?q=...` returns HTTP 409 unless that same session already selected the same query through the UI. This is controlled transient preparation, not a production transaction.

The example Go source navigates, types and clicks through declared Cua controls, waits for the visible preparation result, then requests `catalog.lookup`. Its final output comes from the fixed HTTP response. It contains no site URL, cookie or fixture preparation endpoint. The host verifies browser cookies before admitting the authenticated HTTP call. UI and HTTP events remain separately attributed; host-issued calls and the measured prerequisite are evidence, not a universal claim of causal capture.

## Product lifecycle and recovery

Create versions with `mode: hybrid`, `transport: hybrid`, `read_only: true`, no direct `allowed_origins`, and both browser and HTTP operation IDs. Environment configuration supplies `interactive_policy` and `http_rules`; account configuration supplies the two operation grant maps. The product computes the combined policy hash and refuses a supplied mismatch. Authenticated rules must share the account identity origin. Controlled authentication requires a named browser profile, the expected identity and fixed same-origin loopback identity/sign-in URLs. Production credential acquisition remains unavailable.

Validation requires 2–20 distinct input cases backed by protected visible JSON or configured text outcome observations (text-outcomes.md) in one active standalone capture, separate from every discovery capture. The coordinator reserves that capture, executes saved Go for each input, and obtains a fresh independent Cua observation afterward. Expected evidence, final Go output and fresh UI outcome must agree. Combined operation and HTTP reports are generated by the host; caller-supplied audit claims are discarded. A refused HTTP call prevents promotion even when the UI alone displays the expected result. The version must be built and validated before normal jobs or scheduled execution.

Routine jobs own an exclusive Cua capture and join its shutdown before releasing the account environment. A hybrid HTTP audit is appended as `hybrid.http` in the same capture with host clock, operation, status, workflow owner and version attribution. UI and HTTP references appear in `hybrid_evidence`; job and validation references are protected by normal retention. The audit does not store cookies or response bodies.

For controlled identity expiry, the coordinator retains the same browser after the saved Go process and operation callbacks have stopped. The existing recovery flag is named `interactive_recovery` for both browser workflow modes. Only owner controls are allowed while paused. Continue verifies the expected account, reacquires the same capture, and reruns the original version/input from its entry point. It preserves job ID, capture ID and browser PID, not a suspended Go stack. Wrong identity, three failed continuation attempts, cancellation and access revocation follow the shared recovery lifecycle. Schedules recheck both operation grant families; revocation disables them and drains the paused browser. Service restart does not pretend to resume a lost browser session.

## Reproduction

Start the dedicated controlled fixture:

```sh
work/venv/bin/python examples/hybridcatalog/server.py
```

In another terminal, build the service and run the public API verifier:

```sh
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/workflow-hybrid-product ./cmd/workflow
work/venv/bin/python scripts/verify_hybrid_product.py
```

The verifier owns a private service/state directory. Real Cua discovers one query, obtains independent `green` and `absent` expectations in a fresh capture, and validates agent-authored Go. It checks separate grant refusals, policy mismatch, forged expectations and unvalidated execution. A negative source version requests an unprepared query and must fail with HTTP 409. A routine `notebook` job must return stock 11 and complete browser cleanup. A controlled expiry during saved Go execution then exercises owner-only takeover, wrong-identity refusal and continuation in the same browser. Recovery exhaustion, cancellation and scheduled-job revocation must all release their owned captures. Results are written to `outputs/hybrid-product-checks.json`.

The earlier internal runtime verifier is retained for lower-level prerequisite and credential testing:

```sh
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/verify-hybrid-runner ./scripts/verify_hybrid_runner
work/verify-hybrid-runner
```

Its `outputs/hybrid-runtime-checks.json` is historical runtime evidence, separate from the public product lifecycle report. Neither verifier establishes arbitrary production sessions, native APIs, consequential mixed operations, general visual outcome interpretation or cross-platform execution.
