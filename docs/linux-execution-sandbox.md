# Linux saved-code execution

The internal `linuxsandbox` package runs static Go programs inside an explicitly
configured Bubblewrap boundary. The workflow manager now uses it on Linux for
HTTP, application-operation, interactive and hybrid brokers. Legacy direct
networking is refused. Authored source must select the supplied Unix transport.
The Cua host adapters retain their separate platform gates: this does not make
authentication or every native adapter available. Linux-host native discovery
and protected desktop-field workflows now have the separate adapter path in
[linux-host.md](linux-host.md). The original macOS-hosted Linux desktop workflow
verification remains documented in [linux-workflows.md](linux-workflows.md). Browser discovery and HTTP/interactive execution are covered in [linux-browser.md](linux-browser.md); combined Cua/HTTP session recovery is covered in [linux-hybrid.md](linux-hybrid.md).

## Execution authority

The launcher requires a regular non-setuid `/usr/bin/bwrap`, unprivileged user
namespaces, seccomp, PID file descriptors, proc accounting, and a delegated
cgroup v2 root on Linux arm64 or amd64. `WORKFLOW_LINUX_CGROUP_ROOT` must name a writable delegated root with
`memory` and `pids` enabled for child groups. The coordinator itself runs in
a sibling leaf. Missing delegation fails before launching saved code. Every required namespace
is requested explicitly; unsupported setup fails.
There is no unsandboxed fallback. The trusted launcher sets and reads back hard
and soft CPU, file-descriptor and core limits before starting Bubblewrap. The CPU
monitor enforces the declared budget; the kernel CPU safety ceiling is one
second higher and reported separately. This avoids a kernel tick-rounding kill
just below the declared boundary that final accounting cannot classify exactly.

The child has a read-only empty root containing only its static executable,
`/dev/null`, `/dev/urandom`, and an optional caller-selected Unix broker socket
at `/run/workflow.sock`. It has no host home, libraries, proc or sys mount.
Environment values are explicitly bounded and selected. Mount, PID, network,
IPC, UTS and cgroup namespace identities are checked against the host; user
namespace creation is mandatory. All capabilities are dropped.

A seccomp allowlist permits the static Go runtime, thread creation and Unix
sockets. It denies process creation, TCP/UDP socket creation, mount changes,
new namespaces, memfd creation and unknown syscalls. Clone3 returns ENOSYS for
runtime fallback; clone requires the thread flag. Exec remains available for
the initial executable, but the root contains no other executable or writable
file. The separate network namespace also separates abstract Unix sockets.
The selected broker must enforce operations and credentials outside the child;
mounting a socket does not itself implement that policy.

Bubblewrap's trusted startup receipt identifies the blocked child. Before
release, the parent checks its parent PID, binds a PID descriptor, and records
kernel start time. The monitor checks CPU and resident memory every 25 ms,
rejects accounting failures, and signals through the PID descriptor.
Cancellation terminates the launcher; parent-death behavior and PID-namespace
lifecycle terminate its child. A successful execution or budget/cancellation
result requires verified child exit. A post-wait PID-descriptor poll records
that observation in `ChildExited`.

Each execution gets a fresh cgroup with `memory.max` set to its declared budget,
`memory.swap.max=0`, `memory.oom.group=1`, and `pids.max=128`. Values are read
back before launch. Go's `CLONE_INTO_CGROUP` support places the launcher in that
group atomically; its sandbox child inherits the group, avoiding a numeric PID
migration race. The child cannot see or modify the controller filesystem.
Final `cpu.stat`, `memory.peak`, `memory.events` and `pids.events` are read after
child exit. Cleanup checks population, kills only that owned group if necessary,
and removes it; a cleanup error prevents acceptance of output.

Output is capped at 1 MiB and stderr at 8 KiB. Failed executions return no
successful output. The bounded writer drains excess output so pipes cannot
stall cleanup; the CPU/wall budgets still apply. Final accounting uses kernel cgroup CPU time and charged-memory peak. Sampled
resident memory remains separate. The launcher's inherited peak RSS is not
misreported as the saved program's peak.

## Limits

The memory controller constrains charges assigned to the execution group;
shared pages already charged elsewhere and the host broker/compiler remain
outside it. Charged-memory peak is not RSS. The supplementary RSS monitor can
still overshoot between samples. Cgroup CPU accounting is aggregate for the
owned launch group; CPU time is polled, not a hard wall-time quota. A kernel
exploit is outside this process boundary. Bubblewrap installation and cgroup
delegation remain operator responsibilities; the product never silently grants
itself privileges or changes the host's controller hierarchy.

Only Linux arm64 was exercised on a real guest. amd64 cross-compilation does
not establish working runtime support. Dynamically linked programs are refused.
The shared product runner retains its existing policy, grant, build integrity,
validation, admission and job checks. Real Linux coordinator tests cover broker
jobs, operation grants, persisted completion across restart, and disconnect
cancellation. Their validation evidence is synthetic; full Linux-host Cua
capture-to-release validation, production credentials and arbitrary native
adapters remain unverified. Consequential broker contracts retain their existing
authority checks; Linux saved-process write interoperability is not certified.
Capabilities report Linux resource availability as unknown until the mandatory
per-execution setup succeeds, rather than treating the OS name as a host probe.

## Verification and reproduction

The verifier uses a registered Linux test Space created separately from a
retained stopped test disk. Its configured Space identifier is omitted. It uses the cached Ubuntu
24.04 image under the existing workspace Cua runtime, QEMU/HVF, two CPUs and
2048 MiB RAM. The guest has Linux 6.8.0-147-generic and Bubblewrap package
0.9.0-1ubuntu0.3. Its inherited APT sources were unusable; dependency installation
used a separate temporary official Ubuntu ports source list without replacing
the image's configured source files.

The verifier creates a transient systemd unit inside the guest with `Delegate=yes`
and user `cua`, moves the verifier into a supervisor leaf, and enables memory/pids
for its execution siblings. This requires the image's existing sudo access.
The unit is collected after verification and no persistent system configuration
is changed. Production deployment must supply its own delegation and environment
variable; running on Linux alone is insufficient.

With the registered Space and its persistent daemon running, replace the quoted
`<registered-space-id>` and `<daemon-socket-path>` placeholders below with the
target host's configured values. Keep them quoted so the shell treats each as a
single literal argument.

```sh
work/venv/bin/python scripts/verify_linux_sandbox.py \
  --runner --space "<registered-space-id>" \
  --daemon "<daemon-socket-path>"
```

The verifier copies the selected packages and pinned cached dependencies, builds a
static helper with the guest Go toolchain, and runs tests in the real sandbox.
It then tests the parent and workflow manager under the Linux race detector with
the same static child, runs guest vet, and executes a statically cross-compiled
coordinator test against the guest compiler and sandbox. Guest module downloads are disabled. Its unique
temporary guest source and binaries are removed afterward; the Space remains.

Checks exercise 15 filesystem/network/process/limit observations, runtime
threads, declared versus undeclared Unix broker access, CPU/memory/output
budgets, burst allocation, thread exhaustion, wall timeout, explicit cancellation,
verified child exit, invalid/missing cgroup setup and healthy execution after
failures. The verifier asserts that no owned execution cgroup remains afterward. Invalid setup cannot pass
as resource-limit enforcement. The bounded-copy regression also runs on macOS.

The actual runs exposed defects that were fixed: Ubuntu dash required
separate soft and hard ulimit calls; embedding bytes.Buffer exposed ReadFrom and
let io.Copy bypass the cap. Later integration exposed kernel CPU tick rounding
and launcher RSS contamination. The separate kernel CPU safety ceiling and
per-execution cgroup accounting address those measured failures. The final verifier and full host race/vet results are
recorded under `outputs/linux-sandbox-*` and `outputs/linux-runner-*`. These
reports establish the saved-code execution and controlled coordinator boundary,
not complete Linux product support.

Bubblewrap policy and receipt behavior were checked against its
[upstream documentation](https://github.com/containers/bubblewrap/blob/main/README.md)
and [version 0.9.0 implementation](https://github.com/containers/bubblewrap/blob/v0.9.0/bubblewrap.c).



## Broker protocol and authored source

Both HTTP and native-operation servers can create a private Unix socket in a
fresh 0700 directory, with mode 0600. The runner mounts only that selected socket
into the child. Server shutdown cancels and joins handlers before removing its
owned endpoint. Tokens, exact operation IDs, call budgets, input contracts,
credential injection and audit scrubbing continue to apply. Native requests
retain exact Host matching against the logical broker URL.

Linux sets `WORKFLOW_BROKER_SOCKET=/run/workflow.sock` in addition to the existing
mode-specific URL and token variables. HTTP requests still use that logical URL
and the usual Authorization header. Authored code selects the socket as follows:

```go
if socket := os.Getenv("WORKFLOW_BROKER_SOCKET"); socket != "" {
    client.Transport = &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
        return (&net.Dialer{}).DialContext(ctx, "unix", socket)
    }}
}
```

The standard-library `net` import is admitted. Runtime policy continues to deny
undeclared network authority; the import allowlist is not the containment
boundary. No source rewriting or automatic transport injection is performed.
The catalog example supplies both transports. Existing sources that only use
TCP fail on Linux until their author adapts and revalidates them.

Linux execution reports include namespace identities, verified child exit,
separate user/system CPU accounting, sampled resident memory, final cgroup
charged-memory peak, OOM/thread-limit events and the kernel CPU safety ceiling. Output must remain one JSON value matching
the saved contract; failure output is withheld and known secrets are scrubbed.
The macOS bounded-output writer was also fixed to prevent promoted `ReadFrom`
from bypassing `Write`, preserving the same output limit across both runners.


The cgroup delegation, migration and accounting contract follows the
[Linux kernel cgroup v2 documentation](https://docs.kernel.org/admin-guide/cgroup-v2.html).
Resource migration does not reassign existing charges, which is why the launcher
enters its cgroup at creation rather than moving an already-running workflow.
