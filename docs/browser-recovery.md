# Browser cleanup recovery

`capture.verify_cleanup` now supports tracked local macOS browser captures as well as the existing Android adapter. It is owner-only and available through API, MCP and CLI. It never kills a process, deletes a profile, changes connection state or replays a task.

```json
{"account_id":"browser-account","run_id":"interrupted-capture"}
```

The service records Cua's newly launched browser PID, kernel start identity, independent process group, profile directory and controller ancestor identities in private coordinator state before capture readiness. Ordinary capture results and cleanup evidence do not expose the profile path; the receipt includes a fingerprint. The profile is Cua's isolated profile, never an existing user browser selected by a caller.

A service restart marks an active browser capture interrupted and leaves cleanup unresolved. New captures and queued workflow execution refuse that environment until cleanup is verified. Existing historical records that explicitly reported shutdown uncertainty on restart also receive the fence. Legacy or incomplete records without captured ownership cannot be automatically cleared; the verifier does not infer ownership from a profile name or accept a caller-supplied PID/path.

## Verification

The coordinator requires a terminal unresolved capture and no admitted calls, active jobs, capture teardown or environment lease. It fences account admission and policy changes during verification. On the trusted local macOS host it then checks:

1. The original browser process identity is no longer live. PID reuse never authorizes a signal, and inspection errors refuse recovery.
2. Every recorded Cua controller process identity is no longer live. A frozen controller cannot be treated as gone merely because its browser exited.
3. The host process inventory has no live member of the original browser process group and no live process mentioning the recorded profile directory. This includes group members without a profile argument. Zombies are treated as exited.
4. The original browser identity is checked again after the inventory. Cancellation, malformed/incomplete inventory and persistence errors all leave the fence unresolved.

The process inventory is a current-state observation protected against this coordinator starting new work. It is not a lock against other software on the host. Another independent program can start a browser after the observation. Shared services without a recorded group/profile relationship, renamed/copied runtimes, malicious local users and forensic process attribution are outside this proof. Profiles reused outside this coordinator are unsupported. No stale Chromium lock file is deleted and no CDP command is sent during recovery.

A successful proof appends `capture.cleanup_verified` and atomically stores a separate `cleanup_verification` receipt. The original cleanup error, interrupted capture/task and missing-evidence status remain. A pending account change can settle once all relevant cleanup failures are resolved; disconnected accounts stay disconnected. Failed state persistence does not clear the fence. Receipt checks share the existing Android recovery persistence and account-policy coordination path.

Cleanup verification proves absence of the recorded runtime resources at observation time. It does not prove cookies or application data survived a crash, complete trailing evidence, successful interrupted actions, or permission to retry a consequential submission. Existing transaction reconciliation remains separate.

## Reproduction

```sh
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/workflow-browser-recovery ./cmd/workflow
work/venv/bin/python scripts/verify_browser_recovery.py
```

The controlled catalog fixture must be running on port 7320. The verifier uses a private service/state directory and named Cua profile. After a real Cua navigation and observation, it freezes the exact recorded controller chain and kills only the test service. The restarted service must refuse a new capture and refuse cleanup while the recorded browser remains live. Non-owner recovery also refuses. The harness then terminates its previously identified browser group and requires recovery to continue refusing the surviving frozen controller. Only after the harness kills its own recorded controllers may verification succeed. These fault injections belong to the test harness; the product recovery operation remains read-only.

The verifier restarts the service again, checks receipt durability and that the interrupted task was not replayed, explicitly opens a new capture in the same profile, obtains a fresh Cua observation, and closes normally. Results are saved in `outputs/browser-recovery-checks.json`. Contract tests cover missing ownership, malformed inventory, process-group/profile refusal, kernel live/exited identities, restart fencing and legacy uncertainty. The existing shared recovery tests cover account isolation, cancellation, policy serialization, disconnected-account preservation and failed persistence.
