# Live owner credential rotation

The running service supports owner-only `owner.token.status` and `owner.token.rotate` through API, MCP and CLI. Rotation replaces the service's private `owner.token` file and its live authentication digest without restarting the coordinator. The replacement secret is never returned by the operation, printed by the maintenance CLI, or included in the audit record.

These are credentials for this program. Rotating one does not update provider passwords/API keys, encrypted evidence keys, managed principal tokens or legacy non-owner credentials. It does not revoke account grants or cancel accepted jobs, schedules, captures or already authenticated requests. New authentication attempts with the replaced token fail. Clients holding it in memory must reload their credential.

## Local workflow

With the service running and the normal local owner credential selected:

```sh
work/workflow owner-token-status --state .state --url http://127.0.0.1:7317
work/workflow owner-token-rotate --state .state --url http://127.0.0.1:7317 \
  --expected-fingerprint FINGERPRINT_FROM_STATUS
```

Status returns the current SHA-256 fingerprint, absolute private-file path and `file_matches`. The fingerprint identifies the current high-entropy credential without disclosing it. Review the target and use that exact fingerprint for rotation. An incorrect or stale fingerprint fails without changing the credential; concurrent requests using one fingerprint cannot both commit.

The CLI normally reads the current `.state/owner.token` on each invocation. `WORKFLOW_TOKEN` overrides that file; clear a stale override after rotation, or update the client's private credential source. Existing MCP processes and console tabs retain their old token in memory and must be restarted or reconnected with the new private credential. Do not paste the secret into an agent conversation. The CLI permits only an explicit literal-loopback HTTP endpoint, disables ambient proxies and redirects, and never automatically retries rotation.

API shape:

```json
{"operation":"owner.token.rotate","arguments":{"expected_fingerprint":"CURRENT_SHA256"}}
```

MCP names are `owner_token_status` and `owner_token_rotate`. The response contains `fingerprint`, `token_file`, `file_matches`, `rotated` and an optional durability/audit `warning`; it never contains a token. Delegated principals cannot inspect or rotate owner authority even if they have account administration grants.

## Persistence and recovery

The private file is the single restart authority. Startup accepts existing 64-hex-character bootstrap credentials and newly generated `wfo_` credentials with a 256-bit random secret. It rejects malformed, oversized, symlinked or group/other-readable token files. `wfo_` is reserved and never falls back to a legacy principal alias. Legacy startup mappings cannot alias the current owner token; managed `wfp_` handling remains separate.

Rotation verifies that the current private file still matches live authority, records and syncs an attempt containing only fingerprints, writes and syncs a mode-0600 temporary file, atomically renames it over `owner.token`, and syncs the directory. Rename is the commit point. The in-memory digest switches after rename even if directory sync fails, and the receipt then carries a warning. An uncommitted write failure leaves the prior authority intact. A committed completion-audit failure also returns a warning rather than pretending the old credential remains valid.

If the response is lost or the coordinator exits, read the current private file through the client's secret handling and request status. Do not assume the old token still works or retry with a guessed fingerprint. A stale fingerprint cannot cause another replacement. An attempt-only audit record does not establish whether rename completed; the current file/live status determines that. Process-kill tests do not establish durability under power loss or broken storage hardware.

External edits are not silently loaded into a running service. Status reports a mismatch and rotation refuses to overwrite the changed file. Stop the service before intentional local recovery, restore a valid private owner credential, and restart. As with bootstrap, the local account controlling the private state directory is the recovery authority. If no owner file exists at startup, a fresh credential is created. Filesystem access protection and backup/snapshot retention remain the operator's responsibility; no forensic memory or media erasure is claimed. Windows startup with this private-file authority refuses until validated ACL handling is available; Windows runtime support remains incomplete.

## Verification

```sh
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -race -o work/workflow-owner-token ./cmd/workflow
# Uses the controlled catalog fixture on port 7320:
work/venv/bin/python scripts/verify_owner_tokens.py
WORKFLOW_TEST_GO="$PWD/work/tools/go/bin/go" GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go test -race ./...
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go vet ./...
```

The private-service verifier rotates through the real CLI during a live Cua browser capture, checks old/new/managed/legacy credentials, rejects stale callers and fingerprints, continues the same capture with the new owner, and reads status through MCP. A second rotation's response is deliberately unread; after observing file replacement, the idle coordinator is killed and restarted. The replacement remains authoritative and the old token is refused. The real browser/Go regression then compares three fresh cases. No production owner credential is rotated by this verifier.

Tests cover concurrent compare-and-swap, startup compatibility, reserved-prefix refusal, API authorization, secret-free audit/response metadata, invalid/private-file checks, external-file drift, before/after-rename failure injection, restart authority, local CLI endpoints and redirect/retry refusal. Reports are `outputs/owner-token-checks.json`, `outputs/owner-token-browser-regression.json`, `outputs/owner-token-full-tests.txt` and `outputs/owner-token-vet.txt`. Disk-full and power-loss behavior is not established by injected persistence errors.
