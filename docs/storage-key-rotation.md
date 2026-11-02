# Evidence encryption key rotation

The evidence store now supports offline rotation of its AES-256-GCM key. This covers protected browser/device evidence, executable cookie/bearer handoffs and quarantined incomplete journal tails. Account/run/artifact references, plaintext content hashes, event sequence numbers and saved workflow references stay unchanged. Provider credentials and local-service access tokens are separate credentials and are not changed by storage rotation.

## Operation

While the service runs, the owner can inspect metadata through API/CLI/MCP:

```sh
printf '{}' | work/workflow call storage.key.status
```

The result includes `active_key_id`, `format`, `rotation_pending` and `retained_keys`. No secret or key digest is returned. Other principals are refused, regardless of account grants. MCP calls the operation `storage_key_status`.

Stop the service cleanly and wait for it to release its state-directory lock. Then run:

```sh
work/workflow storage-key-status --state .state
work/workflow storage-key-rotate --state .state --expected-key-id legacy
```

`legacy` is the generation name only for the original single-key format. For later rotations, pass the exact `active_key_id` reported by status. A stale generation is refused. The command needs local filesystem authority over the private state directory, like `serve`; it does not use an HTTP access token. It acquires the same exclusive `service.lock`, starts no scheduler/browser/jobs, and refuses a running service or another maintenance process. Offline operation prevents a long rewrite from blocking evidence ingestion and overflowing collector queues.

The command prints only status and verified/rewritten file counts. An attempt and completion/error record, linked by a maintenance identifier, are appended and synced to `audit.jsonl`. Restart the service with its usual runtime configuration after success. Existing profiles and account mappings remain unchanged.

## Durable migration and recovery

1. Persist a private `evidence/keyring.json` containing a fresh random active key and the previous key. This atomic replacement precedes any artifact migration. Legacy stores remain readable without automatic migration until explicit rotation.
2. Authenticate each journal-referenced raw artifact with its original account/run/artifact AAD. Authenticate every committed quarantine blob with its journal-tail AAD. Encrypt under the active key with a fresh nonce, a versioned envelope and an authenticated generation header. Atomically replace and sync each file before proceeding. Only one artifact, capped at 4 MiB plus framing, is loaded at a time.
3. Remove unreferenced raw blobs and the legacy standalone key file. Sync the evidence directory, then atomically persist only the active key. References and the public journal are not rewritten.

A cancellation, failed file replacement, unreadable/missing artifact or authentication failure leaves the rotation pending and retains the required old key. Already migrated and original artifacts are both readable after restart. Status reports the new active generation. Re-run `storage-key-rotate` with that generation to resume the same rotation; it authenticates already migrated artifacts and rewrites only older ones. The command never discards damaged referenced evidence to finish migration. Restore genuinely damaged ciphertext from a separately verified backup before resuming, if one is available.

SIGINT/SIGTERM cancel between files; no new generation is created for a pending rotation. A malformed keyring fails closed instead of falling back to the old `key` file. An error after an atomic rename can leave the new state installed; inspect status before retrying. A final audit-write error can also accompany a completed rotation, which the printed status distinguishes.

Retiring a key removes it from the live keyring and legacy file. It does not promise forensic erasure from storage media, process memory, filesystem snapshots, backups or temporary files left by an abrupt process failure. Keep backups as internally consistent state-directory snapshots taken while stopped; restore them into a separate directory. Rotation does not make previously copied ciphertext secret again if its old key was compromised. Whole-disk encryption, OS keychain/KMS custody and backup management remain separate work. There is no unvalidated Windows/Linux deployment claim.

## Verification

Focused tests exercise two account scopes, repeated rotations, scoped AAD/ciphertext substitution refusal, old-key retirement, private file modes, quarantined tails, corruption during migration, mixed-generation reopen/resume, stale expected generation, pre-commit failure, cancellation, malformed-keyring refusal, live service lock exclusion and maintenance audits.

The existing real Cua credential verifier has an optional storage migration path:

```sh
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -race -o work/workflow-storage-keys ./cmd/workflow
work/venv/bin/python scripts/verify_credentials.py \
  --binary "$PWD/work/workflow-storage-keys" --rotate-storage \
  --output outputs/storage-key-cua-checks.json
```

It creates controlled accounts, performs Cua discovery and fresh Go/outcome comparisons, verifies key-replacement recovery through the Cua-operated console, refuses rotation while the private service is live, stops it, rotates its evidence store, compares the unchanged journal and exact screenshot bytes, restarts, and runs the saved bearer workflow through delegated MCP. It also rechecks account credential references and subsequent local credential erasure. The provider is a controlled loopback fixture; no real-provider authentication, power-loss durability, filesystem snapshot erasure or general vault integration is inferred.

The measured run rewrote and authenticated protected artifacts, retained an active key, preserved exact screenshot bytes, and completed delegated saved execution after restart. Quarantine migration and partial-failure recovery are covered by the focused storage tests. An initial verifier attempt stopped because screenshot capture was not enabled; the corrected verifier explicitly enables Cua screenshots for this comparison. Results are in `outputs/storage-key-cua-checks.json` and the existing cookie regression in `outputs/account-storage-key-http-regression.json`.

The required full Go race suite, vet and existing authenticated Cua fixture regression remain part of validation.
