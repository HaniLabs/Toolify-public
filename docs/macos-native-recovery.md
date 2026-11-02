# macOS native session recovery

The internal macOS adapter now records and verifies the original CuaDriver daemon, in addition to its private MCP proxy. A real controlled coordinator crash passed nine recovery checks. Public account-scoped API/MCP/CLI routing now uses this primitive; see macos-capture.md for lifecycle, evidence and remaining gaps.

## Why process identity is required

CuaDriver's `get_session` and `list_sessions` describe sessions visible to the authenticated transport lease. A new MCP proxy cannot establish that an old proxy's session has ended by listing its own sessions. Killing only the proxy likewise cannot establish whether a daemon operation remains in flight.

Before any session tool call, `StartNative` connects to the configured Unix socket, obtains `LOCAL_PEERPID` from the kernel, verifies the same-user kernel process birth identity, and durably checkpoints the daemon and private proxy identities. The `check_permissions.source.pid` must match that socket peer. Every subsequent tool call checks the daemon peer/birth identity before and after dispatch. Endpoint loss or replacement makes the session uncertain and stops further calls. This does not authenticate arbitrary same-user software as trusted; the daemon socket is trusted host configuration, and Driver version/app attribution are separately checked.

## Durable lifecycle and recovery contract

The public service uses `StartNativeTracked` and an atomic private state checkpoint. Only the adapter can produce these records; API arguments cannot supply or overwrite a lifecycle claim. Checkpoints contain complete daemon/proxy ownership, a version and timestamp, and one of three phases:

1. `prepared`: ownership is durable before the global pending record and before any session tool call. MCP initialization has completed, but no session tool has been dispatched.
2. `dispatch-enabled`: the global pending record exists and this phase is durably committed before the first session tool. This phase is conservative: tools may have executed even if the coordinator later crashes immediately.
3. `closed`: the private proxy/group are absent, and either no session tools were dispatched or the exact original session was acknowledged inactive by its verified daemon. The closure checkpoint is persisted before removing the global pending record.

The service rejects phase regression and ownership changes. A storage error prevents dispatch or pending-record removal as appropriate. Post-rename errors retain the same committed state in memory; recovery uses whatever valid checkpoint actually survives restart.

`RecoverNativeCheckpointCleanup` always holds the global desktop lease, verifies matching ownership and independently checks proxy/group absence. A `prepared` checkpoint proves no session tools were dispatched. A `closed` checkpoint proves no dispatch or acknowledged session closure. These two cases can resolve cleanup while the original daemon remains alive, including when the pending record was never written or was already removed. A `dispatch-enabled` checkpoint still requires actual absence of the original daemon. Complete tracked ownership plus that absence can resolve a missing pending record without treating file absence as evidence by itself. A pending record for another session always refuses recovery.

The proof method is `macos-recorded-session-quiescence-v2`. Its `basis` distinguishes `durable-checkpoint-before-tool-dispatch`, `durable-session-end-acknowledgement`, and `original-daemon-absence`. `original_daemon_gone` reports the actual process check; it is false when recovery relies on a valid no-dispatch or closure checkpoint. `action_replayed` and `outcome_verified` remain false. An app may already be processing a delivered action even after the Cua session has ended, so business outcome observation and reconciliation remain separate.

The legacy `RecoverNativeCleanup` / `ResumeNativeCleanup` path remains available for ownership-only records and requires original-daemon absence plus a matching pending record or prior durable receipt. Missing ownership, invalid checkpoints and ownership-only legacy captures with neither a pending record nor receipt fail closed. Crashes before the first complete ownership checkpoint remain outside this recovery proof. These are explicit limits, not a reason to manually delete a fence.

Neither recovery path stops a process, starts a daemon, changes permissions, controls an app or replays actions. A shared-daemon restart, when required for an uncertain dispatched session, is a separate owner operational decision because other clients may depend on it.

The public service persists a scoped cleanup observation and intermediate receipt under the desktop lease before removing any pending record. It then marks the historical capture's cleanup verified without changing its interrupted state or original error. A retry after a crash between those steps rechecks the latest checkpoint/process evidence. Receipt persistence failure leaves any pending record in place; removal/sync failures return errors, and sync failure attempts to restore the pending record. A saved receipt does not authorize bypassing a different session's fence.

## Deterministic real crash boundaries

`TestMacCheckpointRealCrashRecovery` uses production `Service.Call` admission and cleanup in subprocess test binaries with the real installed CuaDriver and fixture. An unexported, nil-by-default test hook pauses after a committed boundary; no API, environment option or production CLI flag enables it. The parent kills the coordinator at `prepared`, `closed` (before fence removal), and `fence-cleared` (before terminal capture state persistence). It stops only a matching private proxy if one survives, then reopens the actual service state and calls the owner recovery handler.

All three cases retained interrupted history, recovered with the original daemon still running, preserved exact app/window/process identity and visible search/result values, reopened a fresh real capture, and retained the receipt after another restart. No lifecycle state was fabricated for these boundary tests. The separate public verifier still includes a deliberately simulated intermediate-receipt checkpoint, labeled as such in its report.

```sh
WORKFLOW_TEST_MAC_CHECKPOINTS=1 GOMODCACHE="$PWD/work/go-mod-cache" \
  work/tools/go/bin/go test -race ./internal/service -run '^TestMacCheckpointRealCrashRecovery$' -count=1 -v
```

Results: `outputs/macos-checkpoint-checks.json`, `outputs/macos-checkpoint-tests.txt`, `outputs/macos-checkpoint-vet.txt`, and `outputs/macos-checkpoint-public-tests.txt`. Unit tests cover checkpoint admission before tools, no-dispatch closure on failed admission, failed closure persistence retaining the fence, phase/ownership regression, live-proxy refusal, contradictory checkpoint claims and unrelated pending records.

## Real verification

The harness launches a separate signed CuaDriver app instance through LaunchServices with a private socket/pid-file. A terminal-launched instance reported caller-attributed permissions and was rejected during preliminary setup; the app-launched instance had the established app grants. No new grant request or permission bypass was used.

The harness admits real native pixels/accessibility from the existing controlled AppKit fixture, then kills its own coordinator without cleanup. It verifies refusal while the proxy lives, kills that owned proxy group, and verifies refusal while the private daemon lives. After stopping only its private daemon, it injects a receipt failure, checks the retained fence, persists a real receipt while testing that concurrent native admission remains locked, and explicitly reattaches through the original shared daemon. The same app/window/process and search/result values remain visible; the new session drains normally. The shared daemon kernel identity remains unchanged.

```sh
work/venv/bin/python scripts/setup_macos_fixture.py
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go run ./scripts/verify_macos_recovery
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go run ./scripts/verify_macos_native
WORKFLOW_TEST_GO="$PWD/work/tools/go/bin/go" GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go test -race ./...
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go vet ./...
```

The test intentionally kills only processes whose identities were captured for its private run. Do not run it against an unresolved unrelated native capture. If interrupted, retain its ownership/log files and resolve the pending record through verified cleanup rather than manually deleting it.

Results: `outputs/macos-native-recovery-checks.json`, `outputs/macos-native-checks.json`, `outputs/macos-native-recovery-tests.txt`, and `outputs/macos-native-recovery-vet.txt`. Unit tests cover live daemon/proxy refusal, mismatched and legacy ownership, held lease, failed receipt, cancellation, symlink refusal, permission-source PID mismatch and endpoint loss.
