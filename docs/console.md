# Local operator console

Open the running service's loopback URL, normally `http://127.0.0.1:7317/`. The Go binary embeds the HTML, CSS and JavaScript; there is no frontend build step, CDN, external font or separate web service. Enter the local owner token from `.state/owner.token` or an assigned principal token. The console keeps its credential in JavaScript memory only, clears the input after connection and clears state on Lock, reload or navigation. It never places credentials in URLs, cookies or web storage.

The console uses the same `/v1/call` API and account permissions as MCP/CLI clients. It cannot grant itself authority. A locked shell is publicly readable on loopback but contains no account information. The server rejects non-loopback Host values and cross-origin browser requests, serves a restrictive Content Security Policy and denies framing. All account/task/workflow text is inserted as text; markup in task descriptions is not evaluated. The local host and authorized browser remain trust boundaries.

## Supported operator flow

1. Connect and select an authorized account. Owner tokens can use **Add browser account** to create an isolated persistent profile, including in an empty workspace. This does not verify website sign-in or grant agent access; see [account-onboarding.md](account-onboarding.md). Account lists exclude accounts without `account.get` permission and hide disconnected accounts from non-owners.
2. Inspect Tasks, Jobs or Workflows. Lists contain bounded summaries; detail reads use the corresponding `get` permission. Source and input/output are omitted from lists.
3. Create a natural-language task with an expected text or JSON outcome, then start discovery. An external agent still chooses and executes the Cua actions. The console does not contain a model loop or a deterministic action plan.
4. Select **Take over** on a running task. The service waits for the current action to settle, pauses further agent mutation and retains that exact Cua browser session. With an identity-bound account, the state is `needs-sign-in`, even when the user is taking over for another reason.
5. Use the existing Cua Chrome window. **View current browser** takes a fresh exact-tab observation and retrieves its protected screenshot; it requires both `capture.action` and `evidence.artifact`. It deliberately changes the latest snapshot, so an agent must observe again rather than reuse older refs. This preview is not remote mouse/keyboard control and does not focus the desktop window.
6. Select **Continue**. The service reobserves the same task session and verifies configured identity; a job recovery revalidates its handoff and resumes the same job. Wrong identities remain suspended. Existing retry bounds apply.
7. Run a validated saved workflow from its JSON input form. The console follows its asynchronous job, shows the result and allows inspection of broker request audit metadata. When a job needs sign-in, **Complete sign-in** prepares its account's recovery browser and **Continue** verifies it.
8. Cancel a task or job to stop its owned work. Locking the console only clears the local view/credential; it does not cancel service jobs or sign out of provider sessions.

Visible views refresh every three seconds while the tab is visible. The console serializes mutations, ignores responses from an abandoned account view, and refreshes available controls when permissions change. Revoked account access clears previously displayed details. A failed network refresh reports that displayed information may be stale. Pending account cleanup temporarily removes controls. The service remains authoritative when another client changes state concurrently.

Workflow input drafts remain only in the connected tab's memory. Switching views preserves them, and locking clears them. Pagination loads additional bounded pages and preserves loaded pages during refresh. Summary order is identifier order, as documented by the API; it is not a chronological event stream. The current backend scans in-memory state/workflow metadata for these listings and is not yet a scalable index.

## Account administration

Owners can use **Manage access** to edit per-principal API and configured workflow-operation grants, revoke one principal, disconnect or reconnect. Every mutation carries the loaded policy revision and stops current account work; failed/stale changes require an explicit reload before retry. See [account-permissions.md](account-permissions.md) for defaults, separate grant categories, durability and measured scope. Token issuance is available through the private-file CLI in [managed-tokens.md](managed-tokens.md); the console does not issue tokens or verify website sign-in.

## API additions

- `account.list`: `limit` (default 50, maximum 100), optional `after` from the previous `next_cursor`. Returns only accounts that this principal may inspect through `account.get`, plus current effective operation names. `account.list` itself is available to authenticated principals; it does not override per-account inspection permission.
- `task.list`, `job.list`, `workflow.list`: same pagination with required `account_id`; each has its own API operation grant. Default scoped readers may list and inspect; explicit grants replace those defaults.
- `account.get` now also returns `allowed_operations`. Permission names do not imply admission during account cleanup or disconnection; both are represented separately and enforced on the server.

List pages return `{ "items": [...], "next_cursor": "..." }`, omitting `next_cursor` when finished. IDs sort ascending. These are live lists, not transactionally frozen snapshots: newly inserted identifiers before an existing cursor are seen after refreshing from the first page. API/MCP tool schemas expose the new fields. Total MCP tools: 53.

## Reproduction and measured coverage

Start the service and controlled catalog fixture as in the README, then run:

```sh
work/venv/bin/python scripts/verify_fixture.py --broker --auth --output outputs/console-browser-fixture.json
```

Connect the console, select that report's account, inspect its validated workflow, enter `{"query":"green"}` and run it. The normal job should finish with matching catalog output. Create/start a task, have the agent navigate/sign in through the configured Cua session, then use Take over, View current browser, Continue and Cancel. For job recovery, expire the controlled fixture session, run again, open Complete sign-in, sign in as fixture-bob and confirm that Continue refuses the wrong identity; sign in as fixture-alice and Continue again. The original job ID must complete. These sign-in identities are fixture buttons, not real credentials.

The recorded console check used a separate test-owned service on port 7318 with private state under `work/console-check`, and the actual compiled Go workflow plus real Cua Chrome. UI actions used Codex's computer-use interface. Cua's adapter supplied controlled fixture navigation/sign-in during the test. This validates the console controls and server integration; it is not evidence of a human completing a production MFA challenge.

`outputs/operator-console-checks.json` preserves IDs, final states and checks. Screenshots show the takeover and recovered result. Go tests cover scoped/bounded listings, source/detail omission, revocation, same-origin restrictions and unauthenticated API denial. The full race suite and `go vet` remain required. Visual inspection was on a desktop viewport; small-screen layouts are implemented but not independently validated.

## Remaining work

This is an operator console for the implemented browser/HTTP workflow surface and paused Android tasks. It provides owner-only browser workspace setup. It does not provide verified sign-in/vault onboarding, credential administration, workflow source editing, schedule editing, native desktop sessions, browser focus/remote control, or general production action approval. The console supports [controlled write plan approval and receipt reconciliation](transactions.md): exact account and fields, one submission, fixed limits, expiry and workflow hashes. Production writes remain unavailable. The complete cross-platform program is still in progress.


Android tasks use the structured `android_ui` outcome contract in [android-capture.md](android-capture.md). A paused Android task shows its protected screenshot and observed native controls to the owner. **Continue** verifies a fresh configured-app observation in the same capture; it does not verify an Android account identity. Jobs and saved Go workflows for Android remain unavailable. The reproducible Cua console verifier is documented alongside the native task check.
