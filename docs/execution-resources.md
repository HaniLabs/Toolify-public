# Saved Go process resource budgets

The tested macOS runner bounds saved Go CPU consumption and open file descriptors and now enforces a sampled resident-memory budget (see [memory-budgets.md](memory-budgets.md)) in addition to its existing wall timeout, bounded output and Seatbelt authority. This is a measured execution slice, not general resource isolation or project completion.

## Configuration and reporting

`workflow.create` accepts optional `cpu_seconds`. Zero or omission uses `timeout_seconds`; otherwise the value must be between 1 and `timeout_seconds`, whose maximum remains 120. The immutable version retains an explicit value. Older versions and sealed release hashes remain readable because the new optional fields are omitted when absent. No source rewrite or rebuild is required to run an old version with the new runner.

Every saved execution mode uses the same runner. The service process starts a fixed `/bin/sh` launcher that sets and reads back soft and hard limits: CPU seconds, 128 file descriptors, and zero core-file bytes. Policy and executable paths are positional arguments, never interpolated shell source. A private pipe receipt is closed before `sandbox-exec` starts the saved program. A setting/readback failure prevents execution. These limits are installed in the child, not the service or Cua process.

Some Go runtimes may handle SIGXCPU without exiting, so the macOS host also samples the child through `proc_pid_rusage` and kills the owned process at the CPU budget. Mach absolute counters are converted using the host timebase. Final kernel exit accounting rejects over-budget output even if a short process finishes between samples. A monitor error fails execution; unsupported builds refuse launch. Host-specific experiment timing and hardware timebase observations are omitted.

The sampling budget permits overshoot due to polling, parallel threads and host scheduling. It is not a hard real-time CPU quota. The saved process cannot request a larger budget during execution; changing its declaration requires a new version and validation. A failed run does not automatically deselect a release or replay a job.

Results and newly recorded validation cases include `execution`:

- `cpu_seconds`, `wall_seconds`, `open_files`, `core_bytes`: configured limits.
- `limits_applied`: the trusted launcher's successful readback receipt.
- `cpu_poll_ms`: the parent monitoring interval.
- `user_cpu_ms`, `system_cpu_ms`, `exit_code`, optional `signal`: final OS process accounting.
- `cpu_exceeded`, optional `monitor_error`, optional `context_error`: exhaustion and monitoring/cancellation diagnostics.

A failure before starting the runner can have no execution report. A failure inside setup can have `limits_applied: false`. Neither is a successful execution. Ordinary JSON output is returned only if process execution and output checks succeed. Jobs preserve reports across restart, and API/MCP/CLI return the same stored record.

## Build requirement

The macOS **service** needs cgo and Apple's Command Line Tools/SDK for the small libproc adapter. Bootstrap explicitly builds it with `CGO_ENABLED=1`. A build with cgo disabled can still expose storage and tools, but advertises execution resources unavailable and refuses saved execution. Generated workflow binaries continue to use `CGO_ENABLED=0`; they receive no native observer API.

## Verification

Run the required suite and the controlled product check:

```sh
WORKFLOW_TEST_GO="$PWD/work/tools/go/bin/go" GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go test -race ./...
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go vet ./...
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -race -o work/workflow-resources ./cmd/workflow
work/venv/bin/python scripts/verify_resources.py
CGO_ENABLED=0 GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go test ./internal/workflow -run TestUnavailableCPUMonitorRefusesLaunch
```

Real compiler/OS tests check single-thread and parallel CPU exhaustion before the wall timeout, descriptor exhaustion, independent child readback and refusal to raise hard limits, cancellation, subsequent healthy execution, executable paths containing shell metacharacters, and failed setup. Existing sandbox tests cover destination and file denial across execution modes.

The product verifier owns a private service and read-only loopback catalog. Cua performs discovery and three fresh changed-input observations. An existing agent-authored catalog program with a deliberate CPU-test branch is built, validated and selected. The CPU and memory test branches are stopped or their output rejected; another ordinary job succeeds. Restart preserves the failed job's accounting and selected release; an MCP run and CLI read verify the same contract afterward. This is controlled regression source, not automatic authoring or production-provider validation. The report is `outputs/resource-execution-checks.json`.

## Remaining boundaries

A sampled resident-memory budget with final peak checking is now implemented, with explicit overshoot and nonresident-memory limits (memory-budgets.md). A separate [service-wide admission pool](execution-admission.md) bounds running/waiting saved execution and the sum of declared Go memory budgets. There is still no hard memory, thread, global CPU, or account-wide aggregate resource quota. The service's compiler, Cua browser, Android runtime and host-side operation brokers have separate lifecycles and are outside these process budgets. CPU sampling is local to the owned process; Seatbelt continues to deny subprocess creation. Resource limits do not supply new application authority, credentials, provider approval semantics, or Windows/Linux containment.

References: Apple's [resource-limit manual](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/setrlimit.2.html), [libproc interface](https://github.com/apple-oss-distributions/xnu/blob/main/libsyscall/wrappers/libproc/libproc.h), and [kernel task-usage collection](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/kern/bsd_kern.c). The initial signal-only failure and corrected measurements are local test evidence; documentation alone was not accepted as proof of enforcement.
