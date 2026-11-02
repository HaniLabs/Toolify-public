# Saved Go reads from a Linux desktop

Linux Space environments can opt into saved **interactive/Cua** workflows. In the original verification documented here, Go runs in the macOS host sandbox and calls `desktop.read` through the private host broker; Cua observes the configured Linux window. The separately verified [Linux product-host path](linux-host.md) now runs these workflows with the Linux execution sandbox and a registered local desktop connection. Field reads remain accessibility automation, not a direct business API.

The source in `examples/linuxfields/workflow.go` was authored after observing the real GTK form's Name and Notes fields through product capture. The product stores, compiles, validates and runs submitted source; it does not compile traces into Go. The repeatable verifier reuses this agent-authored source as a regression fixture.

## Owner policy and account authority

Create an immutable environment with an optional policy:

```json
{
  "id": "linux-desktop",
  "kind": "linux-space",
  "space": {"name": "<registered-space-id>", "window_title": "CUA Fixture Form"},
  "desktop_policy": {
    "max_calls": 2,
    "fields": [
      {"key": "name", "name": "Name", "role": "text_field"},
      {"key": "notes", "name": "Notes", "role": "text_field"}
    ]
  }
}
```

Replace the quoted placeholder with the Space ID registered in the target Cua
environment before submitting the environment.

The policy admits 1–16 distinct field keys and exact name/role selectors. Each read returns strings from the observed accessibility `value` property, including empty strings. There are no guessed locators, coercions, arbitrary selectors or actions. Duplicate nodes, missing fields, truncated trees, invalid/zero-area bounds and oversized values/results fail. Positive accessibility bounds do not prove visibility or absence of occlusion. Use a separate environment/account for a different immutable policy; an existing Space cannot simultaneously belong to multiple configured environments.

Delegate `interactive_operations: {"agent": ["desktop.read"]}` in addition to the relevant product grants such as `workflow.create`, `workflow.build`, `workflow.validate`, `workflow.run`, `job.get` and `evidence.artifact`. The owner permission catalog exposes this operation, so existing console permission controls can edit it. The executable receives only the projected fields from the broker; raw trees and full-Space screenshots still require artifact permission. Workflow results and submitted expected values are inspectable workflow/job data, so a policy must not expose values the delegated caller is not meant to read.

A saved version declares `mode: "interactive"`, `transport: "cua"`, `read_only: true`, `operations: ["desktop.read"]`, no origins and no authentication. `workflow.create` binds a hash of the environment ID, Space/window and complete desktop policy. Browser controls and application-api mode are refused for this path. Go sends `{ "operation": "desktop.read", "arguments": { "fields": ["name", "notes"] } }` to `WORKFLOW_INTERACTIVE_URL/v1/call` with its ephemeral `WORKFLOW_INTERACTIVE_TOKEN`. The response is `{ "result": { "name": "observed value", "notes": "observed value" } }`.

`max_calls` is 1–16 per executable invocation. The existing broker additionally serializes callbacks, bounds queued/total calls, rejects unknown operations and records failures even if source catches the error. The capture also has a 100-action/30-minute bound. The executable has the existing host resource limits and cannot reach the VM, MCP endpoint or arbitrary network directly. Authenticated native workflows, business operations, mutations and native recovery are not implemented.

## Validation and execution

Discovery produces protected native observations and evidence references. Create/build the workflow, then open a **different** standalone capture and observe fresh app state. Submit 2–20 distinct input cases with `outcome_evidence` referencing that capture's current successful `desktop_snapshot`; each `expected` object must be a nonempty subset of policy field keys with exact string values. For example:

```json
{
  "input": {"fields": ["name"]},
  "expected": {"name": "freshly observed value"},
  "outcome_evidence": "fresh-run/snapshot-action-end"
}
```

Validation reserves the capture, refuses concurrent capture controls and requires artifact permission. The initial reference must be current, no older than 30 seconds, and bound to the account, environment, window, Linux boot, PID and same action's encrypted tree. Every case obtains a fresh observation before Go, the broker obtains its own read observation, and the coordinator obtains another observation afterward. Go output must equal the expected object and current accessibility values. Failures are persisted and remove validation promotion; caller-supplied match flags, execution reports and actual values are discarded. Authority and capture state are rechecked before promotion.

Routine and scheduled jobs create their own reserved Cua capture, run the validated Go version and compare its output against another fresh protected observation. The output must remain an exact nonempty subset of configured string fields. This currently does not validate arbitrary calculations or broader business semantics. Values changing between the read and final check fail the job. Identical before/after observations do not prove no transient external changes occurred.

A live cancellation check exposed the previous shared job.cancel response returning while capture was still stopping. The cancellation path now waits for worker and capture completion, including repeated requests and already-owned teardown; timeout returns an error. Existing write-reconciliation uncertainty is preserved. Cancel, revoke and disconnect join owned capture cleanup before releasing the environment lease. The application and VM are preserved. Graceful service restart retains workflow policy, validation and evidence. Abrupt loss retains the unresolved Linux capture fence; the owner can verify tracked host-client cleanup through capture.verify_cleanup (linux-recovery.md). It does not replay jobs or claim action success. External humans and unrelated Cua clients remain outside the coordinator lease.

## Reproduction and evidence

Use the configured ready Linux Space and GTK fixture described in
`cua-spaces-linux.md`. Set `WORKFLOW_TEST_SPACE` to the registered Space ID;
the verifier requires the explicit setting and has no host-specific default.

```sh
export WORKFLOW_TEST_SPACE="<registered-space-id>"
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/linux-example-go ./cmd/workflow
work/venv/bin/python scripts/verify_linux_workflows.py
WORKFLOW_TEST_GO="$PWD/work/tools/go/bin/go" GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go test -race ./...
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go vet ./...
```

The verifier uses a private service/state directory and the existing dedicated VM. It captures discovery before referencing the authored source, edits Name and Notes through Cua to fresh random values, validates three distinct field selections, changes Name again, restarts the service, and checks held-out state in a delegated routine job. It also checks policy/classification refusal, artifact permission, forged expected values, API/MCP/CLI execution, one-shot scheduling, undeclared reads, reservation against direct capture calls, cancellation of a confirmed running capture, and revocation/draining with future schedule disabling. The final app read confirms state preservation. The existing browser/Go verifier checks three fresh browser cases afterward.

Reports: `outputs/linux-go-checks.json`, `outputs/linux-go-discovery.json`, `outputs/linux-go-browser-regression.json`, `outputs/linux-go-tests.txt` and `outputs/linux-go-vet.txt`. This is a controlled GTK accessibility validation. Other native apps and platforms, app-specific business APIs, native writes, collectors and automatic action recovery remain separate work under the full project brief.
