# Linux Space cleanup after interruption

`capture.verify_cleanup` supports tracked Linux Space captures on macOS and Linux product hosts. The original macOS verification is described here; [linux-host.md](linux-host.md) records the Linux boot/start identity and kernel group checks. The owner can clear an unresolved host-client cleanup fence after an interrupted service or a failed teardown. Verification performs local kernel reads and acquires the existing cross-service Space lease; it makes no guest RPCs, sends no signals, stops no VM/app and replays no task or workflow.

## Ownership and admission

Before its first MCP request, each newly launched Cua MCP client is assigned a dedicated host session/process group and its kernel birth identity is saved in private coordinator state. The record binds the PID, birth identity, group, configured CLI path, canonical Cua home/state paths and exact Space/window target. `capture.get` and ordinary evidence never return that private ownership record. Normal close also verifies that the client and its process group are absent. Uncertain preparation cleanup propagates a typed error into the durable capture fence instead of being discarded.

A cleanup request requires:

- Owner authority and an account-scoped terminal capture with an unresolved cleanup error.
- No admitted account work, live jobs, capture drains or coordinator environment lease.
- Matching private recorded ownership and current runtime configuration; missing legacy records or incomplete preparation records are refused.
- The same canonical Space file lease used for capture, held through receipt persistence.
- Absence of the original host MCP process identity and every non-zombie process in its recorded process group, with a second identity check after the kernel inventory. Linux additionally requires kernel group absence, conservatively retaining the fence for unreaped groups.

A surviving helper in the recorded group prevents clearance even if the original client has exited. The kernel inventory is bounded and failures refuse verification. PID recycling does not make a new process the original client; reuse of the old process group can conservatively block clearance. The original verifier measured a macOS arm64 host controlling a Linux VM. The Linux-host verifier now separately measures real crash recovery and group absence inside an arm64 Linux Space. Other host cleanup adapters remain unavailable.

The lease excludes cooperating program instances. External Cua clients and descendants that escape the owned group are outside this proof. A host client disappearing does not establish that an already dispatched guest action had no effect or that the application's business state is consistent. Fresh app observation is required before subsequent work. This is owner-invoked cleanup verification, not automatic action recovery.

## Receipt and account state

On success the service appends `capture.cleanup_verified`, with the method `local-linux-space-client-quiescence-v1`, Space name, host PID/group, a scope fingerprint and explicit proof limits. It then persists `cleanup_verification` on the original capture. Paths and kernel birth identity remain private. The capture's interrupted/failed state and original cleanup error are retained; a receipt resolves the admission fence without rewriting history.

A disconnected account remains disconnected. An interrupted task remains interrupted. Queued/running work is not replayed, schedules are not re-enabled, and old snapshot refs are not restored. Repeated verification is refused once there is no unresolved cleanup. The existing account-change settlement logic retains its revision/fencing behavior; receipt persistence failures preserve the unresolved fence.

Example through CLI (the same operation is exposed by API and MCP):

```sh
printf '%s\n' '{"account_id":"native","run_id":"the-interrupted-run"}' |
  work/workflow call capture.verify_cleanup
```

Inspect `capture.get` for the resulting receipt. Reconnect a disconnected account explicitly, then begin a new capture and inspect the live application state. A refusal is not an instruction to terminate the app or VM; this operation does not repair missing ownership or remove live clients.

## Verification

Set `WORKFLOW_TEST_SPACE` to the registered Linux Space ID before running the
verifier; it refuses to use an implicit host-specific target. The script uses a
private coordinator state directory. It sets a fresh GTK Name value through Cua,
records the exact host MCP identity, suspends that private client and kills only
the private service. After restart it confirms the client is still alive before
testing refusal. Only the test harness subsequently terminates that exact
recorded private client; the product verification path never does.

The test also starts a second private coordinator to hold the same Space lease and confirms recovery refuses. After that capture drains, owner verification succeeds. The original interruption/error, task state, disconnected account and receipt survive another restart through API/MCP/CLI. Reconnecting and opening a fresh capture observes the same app process and value, while old refs are rejected. Finally, the new runtime passes the saved Linux Go verifier (fresh comparisons, held-out state, scheduling, cancellation and revocation) and three fresh browser/Go comparisons.

The first crash-test setup did not establish a surviving client: it suspended a process group before parent death and the harness had not checked that the process remained alive. That attempt is retained separately and is not counted as the live-client refusal test. Dedicated sessions plus the explicit post-crash liveness assertion establish the revised test's prerequisite.

Unit tests exercise a surviving process-group helper, a competing lease, canonical path aliases, mismatched ownership, cancellation, legacy state, and refusal to send any MCP request if the ownership checkpoint fails. Full race tests and vet accompany the real checks.

Reproduction:

```sh
export WORKFLOW_TEST_SPACE="<registered-space-id>"
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/linux-example-recovery ./cmd/workflow
work/venv/bin/python scripts/verify_linux_recovery.py
WORKFLOW_TEST_GO="$PWD/work/tools/go/bin/go" GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go test -race ./...
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go vet ./...
```

Reports: `outputs/linux-recovery-checks.json`, `outputs/linux-recovery-tests.txt`, `outputs/linux-recovery-vet.txt`, `outputs/linux-go-checks.json` and `outputs/linux-go-browser-regression.json`. The earlier setup is retained in `outputs/linux-recovery-first-attempt.json`. Private service and evidence state remain under ignored `work/`. The upstream Cua checkout is unchanged.

Opt-in D-Bus captures also persist the separately launched observer client identity and group before guest observation starts. Cleanup verification refuses a live recorded observer even when the desktop MCP client has exited; it retains the Space lease through proof persistence. See linux-dbus.md.
