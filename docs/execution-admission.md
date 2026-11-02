# Service-wide workflow execution admission

Saved workflow jobs and read-only validation batches share a bounded, weighted FIFO admission pool. A reservation is required before the worker starts its Go process or launches its workflow-owned browser/device runtime. The default admits at most **two executions**, reserves at most **1024 MiB** of declared Go memory, and permits **32 waiting executions**. The declaration comes from the existing immutable `memory_mib` spec (256 MiB when omitted).

This is admission control. It does not reserve physical RAM or impose a hard host memory quota. The existing sampled per-process resident-memory monitor remains separate. Compiler processes, standalone captures/tasks, browsers, brokers, helpers, emulators and unrelated processes are outside the memory sum. An interactive recovery browser may already be retained before its resumed Go job enters the queue. The pool bounds execution requests within one service process; it does not coordinate independent services or impose per-account CPU/memory quotas.

## Startup configuration

| `serve` flag | Default | Allowed range |
|---|---:|---:|
| `--max-running-workflows` | 2 | 1–16 |
| `--workflow-memory-mib` | 1024 | 32–16384 |
| `--max-queued-workflows` | 32 | 0–256 |

Zero queue capacity permits immediately runnable work and refuses work that would wait. A workflow whose individual declaration exceeds the service capacity is refused immediately. Changing service limits requires a restart; it does not mutate any saved version. `capabilities.execution_admission` exposes configured limits and scope, without exposing other accounts' jobs or active usage.

Strict FIFO applies to requests that have entered the execution pool. A large reservation at the head blocks smaller followers until it fits or is canceled, preventing starvation through continual bypass. The existing workflow build/validation/promotion mutex still serializes those lifecycle operations; HTTP calls waiting on that mutex have not entered the execution queue. This is not a bound on all incoming requests. A read-only validation batch holds one reservation while its cases run sequentially. Write validation only prepares approval plans; individually approved execution jobs use the same pool as normal jobs and schedules.

The existing environment lease is acquired when a job enters the queue. Another job/capture using that environment is still refused as busy. Separate accounts and environments can queue globally. A full queue refuses a new job before job persistence or lease acquisition; an already persisted write approval remains pending if its launch is refused. A scheduler dispatch refusal is recorded through the existing `last_error` behavior, without silently creating a job or replaying the missed occurrence.

## Job and lifecycle contract

New job attempts include an `admission` receipt:

```json
{
  "memory_mib": 256,
  "queued_at": "2000-01-01T00:00:00Z",
  "admitted_at": "2000-01-01T00:00:01Z"
}
```

`admitted_at` is absent until the worker obtains capacity and passes its post-wait checks. It marks runtime admission, not proof that the Go process or an application action succeeded. Old jobs have no receipt. Explicit continuation creates a receipt for that attempt. API, MCP and CLI expose the same account-scoped job record.

Queued cancellation and account revocation terminate the wait without launching the runtime. Job cancellation joins the worker and releases its reservation before returning. Account state, revision and execution permission are checked again after waiting. Approved writes also recheck plan binding and expiry before any runtime dispatch, in addition to their existing pre-send checks. Cancellation of already running work retains its existing process/capture cleanup semantics; admission control does not undo application effects.

Waiting does not consume the saved process's execution wall timeout. A queued job can wait until capacity, cancellation or service shutdown; callers can cancel explicitly. On shutdown or restart, accepted unfinished jobs become failed/interrupted under the existing lifecycle policy. They are never automatically replayed. Durable receipts preserve the distinction between admitted and never-admitted attempts.

## Verification

```sh
WORKFLOW_TEST_GO="$PWD/work/tools/go/bin/go" GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go test -race ./...
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go vet ./...
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/workflow-admission ./cmd/workflow
work/venv/bin/python scripts/verify_execution_admission.py --binary "$PWD/work/workflow-admission"
```

Pool tests exercise weighted FIFO, head cancellation, zero/full queue capacity, concurrent bounds, and idempotent release. Service tests use explicitly non-runnable metadata to prove queued cancellation, changed account authority, approval expiry, validation cancellation and pre-persistence refusal cannot reach execution. These are synthetic boundary checks.

The independent product verifier owns a private local service and catalog. Three accounts each receive real Cua discovery and two fresh changed-input UI outcomes, then build, validate and promote agent-authored Go. A bounded delay after the catalog read holds a real execution slot. Backend observations and admission receipts check weighted queuing, queue-full refusal, FIFO execution, cancellation, delegated revocation, scheduler admission, shutdown/restart, the independent running-count limit, zero queue capacity, and API/MCP/CLI receipt parity. The ordinary held-out result must still match its Cua outcome. This verifies local HTTP jobs; actual queued native/hybrid recovery and separate-host behavior remain unverified despite the shared gate.

The initial candidate completed six Cua/Go comparisons and its first queue/cancellation checks, then correctly refused a delegated call because the verifier omitted an explicit workflow grant. The verifier setup was corrected and rerun. No result here establishes full project completion.

The execution-admission implementation passed product, exact-outcome, configured-runtime and deployment checks. Full Go race tests and vet passed. These results cover the tested configuration and runtime; deployment-specific state and identifiers are not documented here.
