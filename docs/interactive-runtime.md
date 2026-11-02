# Interactive Go runtime and product integration

Click controls may bind an optional owner-selected `input_route` (`trusted` or `dom_event`). Omission preserves Cua's default; `dom_event` explicitly requests synthetic delivery. Workflows cannot override it and refusals never trigger a fallback. See [linux-browser.md](linux-browser.md) for measured Linux behavior and the Unix broker example.

The product supports `mode: interactive` and `transport: cua` for explicitly declared read-only browser pages and controls on the measured macOS runtime. Environment policy, delegated account UI grants, immutable version-policy binding, fresh protected UI validation, owned browser jobs, scheduled dispatch and cancellation/revocation are integrated. HTTP and native application entry points cannot supply interactive execution authority. Controlled identity recovery now retains the same browser for owner takeover and resumes the same read-only job. Production identity providers and general outcomes remain unavailable. Hybrid execution shares this browser lifecycle with separate HTTP authority; see hybrid-runtime.md.

Saved source remains ordinary, agent-authored Go. It makes bounded requests to an ephemeral local operation broker using `WORKFLOW_INTERACTIVE_URL` and `WORKFLOW_INTERACTIVE_TOKEN`. The process does not receive the product API token, Cua session/process/target identity, browser cookies, direct site networking, native or HTTP broker authority, filesystem access or subprocess capability. macOS Seatbelt enforces the same measured constrained execution path as the other broker runtimes. The runtime scrubs its exact broker token from output and joins admitted callbacks on cancellation. Host adapters must honor cancellation; arbitrary callback code cannot be made safe by this interface alone.

## Host authority contract

The `internal/interactive` adapter accepts an immutable copy of a trusted host policy:

- Explicit page IDs mapped to fixed HTTP(S) URLs, currently without query, fragment or embedded credentials.
- Control IDs mapped to one page, exact semantic name, role and allowed action. The current contract supports textbox typing and button clicks.
- Explicit authority to read visible main-frame page text.
- A host assertion that those page/control operations are read-only in the selected application.
- An adapter-to-host request budget of at most 64 and typed-text budget of at most 4 KiB. The operation broker separately caps calls/handlers.

The read-only assertion is a trusted application policy, not proof that clicking a button or typing into a website cannot have effects. This implementation is demonstrated only against a controlled read-only catalog. Production action approval, side-effect classification, arbitrary authenticated pages and secret-aware page-text handling remain incomplete. Only explicitly authorized page content should be admitted; arbitrary free-text secrets are not automatically recognized.

Saved code requests `browser.navigate`, `browser.snapshot`, `browser.type` or `browser.click`. It selects declared page/control IDs, never raw URLs, PIDs, tool names, scripts or refs. For every type/click, the adapter obtains a fresh Cua semantic snapshot, checks the exact page, and requires one visible main-frame control with matching role/name/action. Missing, hidden, foreign or ambiguous controls refuse execution. The returned ref is used immediately through Cua; no alternate UI framework, coordinate replay or script injection is introduced. Page mutation between observation and action remains a UI timing risk handled by Cua's ref contract, not an atomic browser transaction.

Snapshots return bounded visible main-frame text; they omit images, control values and raw Cua refs. Navigation is checked against the declared URL before the request and against a fresh Cua observation afterward. This is admission and post-navigation checking, not a browser network firewall: redirects or background requests may occur before a mismatch is detected. The product binds `Invoke` to a reserved capture and rejects other capture actions while validation or a job owns it. A routine job acquires the environment lease, launches its own Cua browser, independently checks the final protected visible output, and joins browser teardown before releasing its lease. Authenticated jobs transfer the lease to the retained capture while awaiting owner sign-in. An external capture stop fails the job rather than allowing successful execution against a closed browser.

Every adapter invocation must return an evidence reference. The host may perform additional before-state observations inside a capture action; those remain governed by its own capture lifecycle and budgets. The adapter accumulates refs for both successful and failed runs. Interactive reports retain operation counts, timings and success/failure without raw arguments/results. Validation comparisons have separate `interactive` and `interactive_evidence` fields, and recorded evidence refs are retention-protected. A trusted coordinator must compare actual outcomes and record validation; compilation or successful broker calls alone never promote a version. Two distinct matched cases are required before ordinary internal execution.

### Input-bound composite JSON pages

The opt-in `composite_page` policy builds one fixed-origin JSON query from bounded
workflow inputs and permits only `browser.navigate` and `browser.json_snapshot`.
The coordinator independently reprojects protected structural DOM observations
and applies the declared input, constant and array-length assertions. This is a
separate unauthenticated, read-only policy: named profiles, hybrid execution,
tasks and schedules are not supported for it. The structural result does not
prove HTTP status, an unobscured visual rendering or provider accuracy; the
navigation and network limits above still apply.

The policy currently requires direct Cua on macOS and refuses the Spaces browser
runtime. The controlled composite fixture has been exercised on macOS Apple
Silicon; this does not establish composite support on Linux, Windows or macOS
Intel. See the [Best Buy development example](bestbuy-stock-discovery.md) for
the observed provider-specific scope and its limits.

## Product authority and promotion

The owner supplies `environment.put.interactive_policy` using the policy fields above. Each fixed page must lie within the environment's exact origins. `account.put` and `account.access` accept `interactive_operations`, mapping a selected principal to operation IDs; these grants are required in addition to ordinary API permissions. Account access replacement and revocation cancel/drain current work and disable schedules. Interactive `requires_auth` requires an identity-bound account, a named browser profile and controlled same-origin identity/sign-in endpoints. Every declared workflow page must share the identity origin. The current identity adapter is deliberately limited to literal loopback HTTP; arbitrary providers are not established.

`workflow.create` automatically records a SHA-256 binding over the environment ID and policy. Later validation, execution and scheduling recheck it. Unbuilt or unvalidated versions cannot launch a job browser. The MCP tool schemas expose these fields through the same API operations; no additional tool endpoint is needed.

For `workflow.validate`, provide 2..20 distinct inputs and expected JSON outcomes from one active standalone browser capture distinct from every discovery capture. The caller also needs `evidence.artifact` permission. The service reads protected Cua snapshots, requiring the same account/environment/target, a declared page, and exactly one matching visible main-frame JSON node, or the configured text_outcome projection (see text-outcomes.md). Historical expectation snapshots may cover different inputs within that fresh capture. The capture is reserved while each Go case executes; the service then takes its own new Cua snapshot and requires both saved Go output and fresh projected visible output to match the expectation. Failed execution records a failed comparison and removes promotion. Supplied audit fields are discarded.

Promotion rechecks the capture and account revision before publication. Routine job results retain adapter and final-observation evidence, including failure audits, and configured provenance retention protects those runs. Scheduled jobs recheck the creator's current authority. Revocation during bounded Cua preparation waits for launch to settle and graceful close, preventing early lease release.

## Real verification

The checked-in `examples/interactivecatalog/workflow.go` was authored from actual Cua observations of the catalog textbox, button and visible JSON result. It navigates to the declared page, types an input query, clicks Search, and polls visible content for the matching JSON outcome. It has no fixture API URL and cannot bypass Cua through direct HTTP.

```sh
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/workflow ./cmd/workflow
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/verify-interactive-runner ./scripts/verify_interactive_runner
work/venv/bin/python scripts/verify_interactive_runtime.py
```

Run the controlled catalog fixture on port 7320 first. The verifier creates a private service and discovery capture, performs a real Cua search, then opens a distinct capture for independent expectations. The internal runner builds the agent-authored source, executes two changed inputs through Cua, obtains another independent Cua snapshot after each execution, and compares both outputs against the separately observed expectations. It records promotion only in its private runtime version store. A subsequent routine run uses a third query without a model call. The coordinator closes the capture and requires completed cleanup.

`outputs/interactive-runtime-checks.json` and `outputs/interactive-runtime-execution.json` retain the measured evidence. Real Go sandbox tests also check direct network/file/subprocess denial, withheld authority, token scrubbing, cancellation/joining and refusal of unvalidated ordinary execution. Adapter contracts cover unknown arguments, fresh refs, ambiguous/foreign/hidden controls, policy copying and budgets.

The product verifier runs separately from the earlier internal runner:

```sh
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/workflow-interactive-product ./cmd/workflow
work/venv/bin/python scripts/verify_interactive_product.py
```

It uses a private service with a delegated principal. It rejects missing UI grants, a foreign policy hash, unvalidated execution and forged UI expectations; validates `green` and `absent` in a fresh capture; runs `notebook` in a job-owned browser; rejects concurrent capture actions; then revokes the principal during scheduled browser startup and verifies canceled work, disabled scheduling and completed cleanup. The verifier adds a two-second test-only Go pause so the concurrency check is reproducible. `outputs/interactive-product-checks.json` records this controlled integration evidence.

Still required for the full interactive mode: production authentication and automatic authorized sign-in, broader outcome predicates, production action approval and broader platform/app verification. Hybrid Go execution is documented separately in hybrid-runtime.md. The controlled catalog tests do not establish those capabilities.


## Same-browser controlled authentication recovery

For an authenticated interactive version, the coordinator verifies the actual owned browser cookies against the account's fixed read-only identity endpoint before saved execution, before every brokered Cua invocation and after execution/outcome observation. It reuses the existing encrypted handoff mechanism for verification/audit, but the saved Go process never receives cookies, identity-endpoint network access or `WORKFLOW_SESSION_JSON`. A reusable HTTP session alone is insufficient: each check reads the cookies from this exact browser.

On a `needs-sign-in` failure, the runner first joins the Go process and callbacks, navigates its same browser to the account's fixed sign-in URL and retains the capture/environment lease. No new browser is substituted. The durable job exposes `interactive_recovery: true`. `job.takeover` returns that same run. The local console exposes Complete sign-in and Continue; the user may use the existing Cua Chrome window. API `capture.action` controls are owner-only during this pause, and all other jobs remain excluded from the environment. Saved-code control remains unavailable while paused.

Continue verifies the active identity, rejects a wrong account, then transfers the same capture back to the same job. Its immutable version and structured input are preserved. Go restarts from its entry point; this is appropriate only for the explicitly read-only contract and is not arbitrary program-counter continuation or transaction replay. Each Continue consumes one of three recovery attempts, including failed verification. No model call is required for a normal run or this verified continuation. Automatic password/2FA delivery is not implemented.

Cancellation, exhausted retries and account revocation close the retained browser. Capture timeout or loss marks a paused job failed; service restart cannot claim to resume a lost session and preserves the existing cleanup fence. Job capture provenance is retention-protected even when authentication failed before Go produced a report. The browser's existing 30-minute lifetime includes time spent waiting for sign-in. Identity observations and UI actions remain separate events rather than an atomic website transaction.

Reproduce on the controlled catalog fixture running on port 7320:

```sh
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/workflow-interactive-recovery ./cmd/workflow
work/venv/bin/python scripts/verify_interactive_recovery.py
```

The verifier discovers and validates an authenticated workflow through real Cua, checks routine execution, expires fixture authentication while saved Go is running, rejects a wrong identity and delegated paused controls, and verifies the same job ID, capture ID and browser PID after continuation. It also tests exhausted retries, cancellation and revocation cleanup. A separate Cua-controlled fixture account performs server expiry during a six-second test-only Go delay. No production identity, passkey provider or generic credential transfer is demonstrated. Results are retained in `outputs/interactive-recovery-checks.json`.

One concurrent regression run reported `signal: killed` while closing a Cua controller during scheduled startup revocation. The service retained its cleanup fence. A subsequent owner verification confirmed the tracked browser and controllers absent and preserved the historical error; the standalone regression then passed. `outputs/interactive-recovery-cleanup-observation.json` records the failure and absence proof. The trigger for the controller's delayed exit is not established; this is not a claim that every teardown is reliable under concurrent host load.
