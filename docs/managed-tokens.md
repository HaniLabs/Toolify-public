# Managed app and agent tokens

The local service can now issue, list and revoke expiring app/agent bearer tokens without restarting. Tokens authenticate a non-owner principal; the account's existing principal/action grants determine what it may do. Issuing a token does not edit those grants. A token for a principal that already has account access immediately inherits that access.

These are credentials for this program's API, CLI, MCP and console. They are not website passwords, provider API keys, authentication handoffs, or a replacement for Cua Keyvault. The owner bootstrap token remains in `.state/owner.token`.

## Issue to a private file

With the service running and the owner token selected:

```sh
work/workflow token-create --principal catalog-agent --label laptop --expires-in 86400 --out work/catalog-agent.token
```

The CLI reserves a new mode-0600 file before requesting issuance. This private-file path is verified on macOS; Windows explicitly refuses it until ACL handling is implemented and validated. Existing files and symlinks are refused, so repeating this command cannot overwrite a credential or mint an extra token for an occupied destination. Only token metadata reaches stdout; the secret is written and synced to the requested file. Use a client-side secret loader to supply that file's value as `WORKFLOW_TOKEN` or an HTTP Bearer credential. Do not paste the file contents into source or chat.

`token-create` accepts only a local HTTP service URL through `--url`. The default lifetime is 24 hours; explicit lifetimes are 1 second through 90 days. A known token that cannot be saved is revoked on a best-effort cleanup path, and the partial destination is removed. If cleanup fails, the error identifies the token ID to revoke. A lost issuance response can leave an unreachable active token: inspect owner metadata and revoke it before retrying. The server cannot redisclose a secret because it never stores the original.

Use **Manage access** in the console or `account.access` to configure the principal's account permissions. Do not distribute the owner token to applications.

## API and MCP

- `principal.token.create`: owner-only; `principal`, optional non-secret `label` (up to 256 bytes) and `expires_in_seconds`. Returns `metadata`, the secret `token` exactly once, and a disclosure notice. API/MCP clients must handle this response as a credential; the private-file CLI is the preferred issuance path.
- `principal.token.list`: owner-only; bounded `limit` and `after` cursor. Returns ID, principal, label, timestamps and active/expired/revoked state. Never returns a secret or digest.
- `principal.token.revoke`: owner-only; `token_id`. Idempotently refuses subsequent authentication with that token, including requests on existing HTTP connections. Other tokens for the principal remain usable.

The MCP names are `principal_token_create`, `principal_token_list` and `principal_token_revoke`. The total tool count is 53. Token administration is excluded from delegatable account permissions.

Token revocation and expiry affect future authentication. They do not cancel a request already admitted, remove the principal's account grants, or cancel durable jobs/schedules accepted under that principal. Use `account.revoke` to remove account access and drain work, or account disconnect to stop the whole account. The console checks periodically while visible and locks when a subsequent API request gets 401; an idle hidden tab is not proactively erased by server push.

## Storage and compatibility

Each token contains a random 128-bit identifier and a separate cryptographically random 256-bit secret. The service persists only a SHA-256 digest and metadata in its private state. Authentication checks expiry/revocation on every request and compares the digest in constant time. Invalid persisted records cause startup to fail. State replacement follows the existing atomic commit contract; after a post-rename sync error, installed state remains authoritative even though the caller receives an error.

The store permits at most 4,096 records. At capacity, issuance may reclaim expired/revoked records; it never evicts active tokens. A reclaimed token remains invalid. Listing is a live ID-ordered view, not a frozen historical ledger. Existing service audit entries record token-management operations without token values; this is not a comprehensive token-use audit or distributed credential service.

Legacy `.state/principals.json` credentials remain supported as startup-only configuration. They are not migrated, listed or revoked by these operations, and changes still require a restart. Legacy principal identifiers must be valid non-owner identifiers. The `wfp_` namespace is reserved for managed tokens; a token in that namespace never falls back to a legacy mapping, preventing a revoked credential from being reaccepted through an alias. Live owner-token rotation is documented in [owner-token-rotation.md](owner-token-rotation.md); automatic legacy-token migration remains unfinished.

## Verification

```sh
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/workflow-tokens ./cmd/workflow
work/venv/bin/python scripts/verify_managed_tokens.py
```

Start the controlled catalog fixture first as documented in the README. The verifier owns a private service, issues tokens through the compiled CLI, runs the authenticated Cua/Go fixture checks, grants explicit runner permissions, and executes the saved Go workflow with a managed token. A separate real Cua session logs into the console using that token and verifies that revocation locks the next refresh. Another token for the same principal then runs a changed workflow input after service restart. The script checks expiry, cross-account refusal, retired-token rejection after restart, metadata disclosure boundaries, and absence of plaintext issued secrets from state/audit files. No provider credential is supplied.

Results: `outputs/managed-tokens-verification.json`, `outputs/managed-tokens-http-regression.json`, and `outputs/managed-token-console.png`. Backend/CLI tests cover authorization, reserved-namespace fallback refusal, restart persistence, malformed input, pagination, real elapsed expiry, capacity reclamation without active-token eviction, invalid persisted owner-token refusal, failed state replacement, private-file permissions and destination exclusivity. Full race and vet checks remain required. Disk-write cleanup and directory-sync failure handling are code-inspected; no disk-full or power-loss test is claimed.
