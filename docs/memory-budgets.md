# Saved Go resident-memory budgets

Saved Go versions now have an immutable `memory_mib` declaration. Omitted or zero uses **256 MiB**; an explicit value must be **32–1024 MiB**. Admission and execution both validate the declaration. All four execution modes use the same runner. A different budget requires a new version and normal validation/promotion.

The macOS host service reads `ri_resident_size` through the same libproc call used for CPU accounting every 25 milliseconds. It kills the owned saved process when an observed resident set reaches the configured threshold. The monitor runs outside the saved program's sandbox; no workflow heap setting or environment variable can enlarge the declared budget. Existing Seatbelt rules deny subprocess creation. The compiler, browser, emulator, host brokers and other jobs are outside this per-process budget.

This is **sampled resident-memory enforcement, not a hard OS memory quota**. Allocation can overshoot between samples or while the service is delayed by scheduling. Resident memory excludes swapped/compressed pages, virtual address reservations and other host-side consumption. This monitor does not reserve physical memory or prevent all host memory pressure. The separate service-wide execution pool now accounts for declared budgets before admitting jobs and read-only validation batches; see [execution admission](execution-admission.md).

## Final accounting and outcome acceptance

After process exit, the runner also checks the kernel's peak resident set. An over-budget process's JSON output is rejected even when it exits with code zero or the peak occurs between samples. Final accounting cannot undo earlier resource consumption. Missing final accounting or monitor errors fail execution. Unsupported service builds still refuse launch.

New execution and validation reports include:

| Field | Meaning |
|---|---|
| `memory_mib` | Effective configured budget, including the 256 MiB default. |
| `memory_poll_ms` | Configured 25 ms sampling interval; not a maximum scheduler delay. |
| `sampled_resident_bytes` | Largest resident-set sample collected by this monitor, when nonzero. |
| `peak_resident_bytes` | Final kernel peak resident set in bytes. |
| `resource_samples` | Number of successful CPU/memory samples, omitted when zero. |
| `memory_exceeded` | True when a sample or final peak reaches the budget; omitted means false. |

CPU, file-descriptor, core-file, cancellation and exit reports retain their existing meanings. `limits_applied` is the trusted launcher's CPU/descriptor/core readback; memory enforcement is host monitoring, not a shell `ulimit` claim. `capabilities.execution_resources.resident_memory_budget` advertises the supported monitor; the existing `memory_limit: false` continues to distinguish unavailable hard memory isolation.

All new serialized fields are optional when zero, so loading old sealed versions and validation records preserves their hash representation. Old versions run with the new 256 MiB default. An old workflow exceeding that default can now fail explicitly; changing its budget requires a new validated version. A failed run neither replays automatically nor changes the selected release.

## Verification

```sh
WORKFLOW_TEST_GO="$PWD/work/tools/go/bin/go" GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go test -race ./...
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go vet ./...
CGO_ENABLED=0 GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go test ./internal/workflow -run TestUnavailableCPUMonitorRefusesLaunch
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -race -o work/workflow-memory ./cmd/workflow
work/venv/bin/python scripts/verify_resources.py --binary "$PWD/work/workflow-memory" --output "$PWD/outputs/memory-budget-checks.json"
```

Real compiler/sandbox tests use page-touched allocations rather than virtual reservations. Controlled cases cover an allocation reaching its configured budget, a burst whose final peak exceeds sampled values and whose code-zero output is rejected, a smaller successful allocation and final accounting without a sampling goroutine. The host-specific resident-set measurements are omitted; they are individual observations, not worst-case overshoot bounds. Detailed local measurements remain only in private verification artifacts.

The product verifier uses an existing agent-authored catalog workflow with deliberate CPU/memory test branches. Real Cua discovery and three fresh changed-input outcomes validate ordinary reads. It checks failed CPU/memory jobs with rejected outputs, a subsequent healthy job, persisted failure accounting and unchanged release selection after restart, and MCP execution/CLI reporting. It owns a private service and fixture. This is controlled verification, not production-provider authentication or general code-generation proof.

The product check exercised a memory-limited branch, a subsequent normal job, a post-restart MCP job and fresh Cua/Go validation comparisons. Host-specific timing and resident-set measurements are omitted. Full race tests, vet and cgo-disabled refusal checks passed; the monitor-lifecycle regression also passed.

The default-budget regression is separately recorded in `outputs/memory-default-regression.json`; explicit-budget product results are in `outputs/memory-budget-checks.json`.

The installed SDK's `sys/resource.h` supplies the libproc resident field. Apple's [Darwin getrusage source manual](https://github.com/apple/darwin-xnu/blob/main/bsd/man/man2/getrusage.2) documents peak resident size in bytes. Unit conversion is platform-specific; this does not establish Linux/Windows support.

Remaining containment work includes hard memory/virtual-memory isolation, thread and aggregate account quotas, broker/compiler/browser budgets, and Windows/Linux execution environments.
