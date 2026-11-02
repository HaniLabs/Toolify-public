# Account permissions in the console

Owners can select **Manage access** on an account to assign operations to an existing app or agent principal, revoke that principal, disconnect the account, or reconnect it. This closes the setup-to-sharing gap for owner-created browser accounts. It does not issue access tokens, import credentials or verify a provider identity.

Choose an existing principal or enter its configured identifier. New principals start with no permissions selected. The editor separates account API permissions from configured HTTP, native and interactive workflow operation IDs. Workflow execution may require grants in both categories. The choices come from the service's operation definitions and the account's immutable environment configuration; a listed permission does not establish runtime/platform support or authentication.

**Use scoped reads** selects the existing backend read defaults and clears other selections. It excludes protected artifact retrieval, discovery mutations and workflow execution. **Clear permissions** records explicit empty grants rather than falling back to defaults. Applying a principal edit preserves the other principals and their operation maps. The backend continues to reject owner operations and undeclared HTTP/native/interactive operations.

Every change stops all current work for the affected account and disables its schedules, even when granting more access. The dialog states this before submission. Revocation removes one principal; it does not affect that principal's access to other accounts. Disconnect erases executable handoff material and retains the profile and evidence. It does not sign out at the website. Reconnect does not restart canceled work or schedules, and authenticated execution still requires a fresh verified handoff.

## Revision and durability contract

`account.get` includes the durable account `revision`. Owner responses now also include `permission_catalog`, with delegatable account operations, default scoped reads and configured HTTP/native/interactive choices. Non-owner responses omit the catalog. Existing account inspection permissions are unchanged.

`account.access`, `account.revoke`, `account.disconnect`, `account.reconnect` and `account.session.clear` accept optional `expected_revision`. The console always supplies the revision it loaded. The backend compares it under the state lock before changing policy or canceling work. Missing revisions retain compatibility with existing API clients; supplied null, invalid or stale revisions are refused. MCP schemas expose this optional field. The token-management addition brings the total tool count to 53.

A stale form retains its draft and displays an error. **Reload saved permissions** explicitly discards that draft and loads the current policy. Mutation controls are disabled after an error until reload, because a failed response may have followed a committed change. The console does not automatically resubmit a policy.

Account policy updates stage a new account map and use the same atomic state replacement as account creation. A failure before rename leaves the old policy and admitted work untouched. If rename succeeded but the directory sync failed, memory retains the installed policy, cleanup proceeds, and the account stays fenced with an error. The service must not restore older grants after a new policy has already reached the state file. This is a durability boundary, not a claim of power-loss testing on every filesystem.

## Verification

```sh
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go run ./scripts/verify_permissions
```

This starts private service and fixture instances and uses real Cua to operate the console. It verifies scoped reads, a separate declared HTTP grant, stale-edit rejection after a second owner client changes the policy, explicit denial, preservation of another principal, and access isolation between two accounts. It starts a real Cua task before revocation, verifies the resulting interrupted capture, checks owned browser process exit, and exercises disconnect/reconnect without task replay. A service restart verifies the final policy; a reader login verifies that owner controls and the revoked account are absent.

The first verifier assertion incorrectly expected a completed capture after revocation. The service correctly recorded `interrupted`; the corrected verifier requires that state, no cleanup error and owned process exit. `outputs/account-permissions-verification.json` retains that correction and the final evidence. `outputs/account-permissions-console.png` shows the owner dialog. Backend tests also cover malformed/stale revision guards without cancellation, owner-only catalogs, undelegatable choices, rename failure, and existing cancellation/schedule behavior. Full race/vet and the real authenticated Cua/Go regression remain required.

The console uses the backend catalog for Android/native and interactive grants, but the new real UI verifier exercises browser accounts and an HTTP operation. Existing backend suites cover native/interactive authorization; this turn does not add a new Android runtime claim. Managed local-service token issuance is now available through the private-file CLI ([managed-tokens.md](managed-tokens.md)). Provider credential updates, verified production sign-in, vault integration, and environment policy editing remain unfinished.
