# Exact-browser Keyvault login coordination

## Delivery status

Test-credential provisioning and approved password delivery are incomplete. No
live provider approval, successful password fill, production identity check, or
authenticated Go validation is claimed here. Synthetic provider responses and
controlled fixture identity checks verify coordination boundaries only.

The readiness diagnostic is point-in-time information. It does not establish
that a vault is initialized or unlocked now, that a request remains available,
or that credentials were delivered. Keep deployment configuration, provider
state, capture receipts and local run observations out of source control. See
[keyvault-readiness.md](keyvault-readiness.md) for the public readiness boundary.

## Public flow

Use an immutable browser environment with `browser_runtime:"spaces"` and an account configured with `sign_in_url`, `identity_url` and `expected_identity`. The sign-in page must belong to the environment's allowed origins. The provider is the exact CLI/home used by that owned browser, which can differ from the separately configured read-only Keyvault diagnostic. All login operations are owner-only and excluded from delegated account grants.

| Operation | Required arguments besides `account_id` | Behavior |
| --- | --- | --- |
| `auth.login.get` | `run_id` | Returns projected status and product attempt ID, including historical interrupted attempts. No provider request IDs or browser handles. |
| `auth.login.request` | `run_id`, current `expected_revision` | Checks live capture and provider readiness, then records the exact plan before filing consent. One attempt per capture. |
| `auth.login.continue` | `run_id`, current `expected_revision`, `attempt_id`, `approved_in_cua:true` | Explicit owner continuation of the same live attempt after approving in Cua. The acknowledgement never substitutes for provider approval. |

MCP replaces dots with underscores; CLI uses the same operation names. URL, provider path, username, request ID and browser-binding overrides are refused. A running task or workflow cannot be interrupted by login: use an idle standalone capture, a paused task, or an interactive job already waiting for sign-in. Capture locking serializes the operation; account revocation cancels admitted work through the existing lifecycle.

The paused-session console offers **Request saved-password sign-in**, then **I approved in Cua — continue sign-in** only for a pending attempt. It never polls the fill operation. A filled result offers **Verify account identity** and instructions to complete challenges in the same browser. Independent cookie handoff currently supports the controlled loopback identity contract; production identity verification remains unfinished. Successful verification releases the capture reservation and records `identity-verified`. The task/job still requires its existing Continue operation, which rechecks authentication. Historical verification does not establish current session validity.

Pending attempts permit snapshots but block mutations. After fill, only owner mutations for challenge recovery are allowed until identity verification succeeds. Uncertain attempts block further control and require capture cleanup. Interactive validation cannot take a reserved sign-in capture. Closing or restarting never resumes an approval; unfinished attempts become interrupted and existing browser cleanup fences still apply. Provider-side pending requests are not automatically canceled.

The private plan fixes provider CLI/home, account and revision, requesting actor, exact URL, Space, session, target and tab. The transport uses the same CLI/home as the browser's MCP client. It checks provider readiness before either request or continuation, rejects changed browser bindings, and sends the outer `request_site_login` tool with the stored handles. There is no caller-supplied request ID, username override, relay plaintext permission, approval operation or vault initialization. URLs require HTTPS except literal loopback HTTP for controlled fixtures.

Cua's first request records the site and target Space; the later approved fill carries browser handles. The product must therefore retain the exact private plan across those two calls. A required journal callback runs before dispatch (`requesting` or `filling`) and after the response. It must atomically persist and sync the private record; a callback failure fences the in-memory attempt. Pending results become `awaiting-approval`. Each continuation requires a new explicit user action; there is no polling, automatic retry or automatic resume. Cua still enforces its own approval independently.

Transport errors, denial, malformed results, response binding mismatches and journal failures leave the attempt `uncertain`, with further calls refused. Provider error text is withheld. `InterruptLogin` converts unfinished saved attempts to `interrupted`; it does not replay or cancel provider requests. The service invokes this on recovery and retains the existing capture cleanup fence. A new constructor alone does not enforce uniqueness; the public service additionally retains one private attempt per capture.

Filled results must match the Space, session, target, tab and origin. They become `filled-unverified`, even when Cua reports that the form was submitted. The public projection contains only phase, submitted and `identity_verified:false`; request IDs, provider paths, username hints, page URLs and unknown fields are withheld. It creates neither authentication material nor a verified session. Independent account identity and challenge handling remain necessary.

The readiness query is bounded to eight seconds. A login RPC is bounded to thirty seconds, with a twenty-second provider decision wait. On transport timeout, the adapter terminates its own MCP client; the integrating service must close the browser and retain its cleanup fence when cleanup cannot be established. The provider daemon and other Spaces are not terminated. The unit suite does not establish live timeout/password behavior.

## Attempt diagnostics and pending-state limits

`auth.login.get` now includes `started_at` for newly journaled attempts and a
bounded `failure_reason` for failed/interrupted attempts. The start time is the
local time the first attempt was journaled; it is not an approval or expiry time.
The console shows it alongside the provider-expiry limitation and a readable
failure explanation. Existing history without these fields remains readable; an
uncertain record with no known reason reports `outcome_unknown`.

| Reason | Observed boundary |
|---|---|
| `transport_unavailable` | The bound RPC did not return a usable result, including cancellation/deadline or RPC errors. |
| `provider_refused` | The tool envelope reported an error or a structured refusal. It does not distinguish user denial, expiry, missing request or another provider failure. |
| `response_invalid` | The tool envelope/result was malformed, ambiguous, oversized or outside the expected result contract. |
| `binding_mismatch` | The owned browser binding changed or the response failed exact request/browser/origin binding. |
| `journal_failed` | The attempt could not be durably recorded. |
| `interrupted` | Service recovery interrupted an unfinished attempt. |
| `outcome_unknown` | Historical or unrecognized diagnostic data cannot establish a more specific reason. |

These are observations, not retry permissions or proof of zero side effects.
Errors after a journaled request/fill transition retain the existing uncertain/replay fence.
Provider free text, unknown codes, usernames, paths, request IDs and browser
handles are not public diagnostics. Typed adapter failures use a fixed allowlist;
unknown stored reasons are projected as `outcome_unknown`. No errors are inferred
by searching provider message text. Duplicate JSON keys are rejected in both the
outer tool response and the inner result before binding validation.

`awaiting-approval` remains a saved product observation. It does not poll the
provider or claim that approval happened or that the request remains available.
The provider controls expiry. There is no local countdown, automatic approval,
new request, retry or background credential use. A user-confirmed continuation
still calls the same bound request once and must independently verify identity
after a valid fill.

Bootstrap the development environment as described in the repository README.
The commands below assume its default `work/venv` and `work/tools/go` paths; use
the corresponding paths from your local setup if they differ. Supply the selected
Cua executable and home, a caller-selected PID to monitor, and every file whose
contents must remain unchanged:

```sh
work/venv/bin/python scripts/verify_site_login_diagnostics.py \
  --cua-cli /path/to/cua-cli \
  --cua-home /path/to/cua-home \
  --monitor-pid PID_TO_MONITOR \
  --monitor-file /path/to/protected/state-file \
  --monitor-file /path/to/protected/owner-token
WORKFLOW_TEST_GO="$PWD/work/tools/go/bin/go" GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go test -race ./...
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go vet ./...
```

The Go diagnostic test starts its own isolated service. The verifier only
observes the caller-selected PID's start time and checks that it remains the
same process; it does not signal that process. It hashes each explicitly
supplied `--monitor-file` before and after the check. These checks do not prove
which process owns or serves the isolated test endpoint. The placeholders above
are not runnable values.

The diagnostic verifier creates owned Cua browsers and uses the actual owner
console/HTTP API, with a synthetic provider pending/refusal pair. It verifies
visible start/expiry guidance and refusal reason, missing retry controls, exactly
two synthetic dispatches, unverified identity and browser cleanup. The focused
and full race tests cover
transport, provider, malformed/duplicate response, binding and journal failures;
restart persistence, unknown/legacy projection and replay refusal. These checks
prove diagnostic behavior, not actual saved-password delivery.

## Validation and boundaries

The isolated verifier exercises refusal and coordination boundaries using test-owned resources. Provider configuration and private test results are not included in this source snapshot.

Unit contract tests cover journal-before-dispatch ordering; failures before and after both calls; lost responses and denial; exact transport arguments and changed-tab refusal; mismatched/malformed responses; readiness and cancellation; concurrent start; restart interruption; and separation of fill from identity. Positive pending/fill responses in those tests are explicitly synthetic. They are not evidence of real provider approval or password delivery.

Validation suites cover the refusal, consent coordination, persistence,
identity and cleanup boundaries using test-owned resources. Positive pending or
fill responses in synthetic tests do not establish real provider approval or
password delivery. Fixture cookie identity checks establish the product's
identity boundary for that fixture only; production identity verification and
authentication transfer remain unfinished.

Deployment-specific configuration and private smoke observations are not included in this source snapshot. The described integration requires independent configuration and validation.

Reproduce the actual refusal check from the repository root:

```sh
work/venv/bin/python scripts/verify_site_login.py
work/venv/bin/python scripts/verify_site_login_product.py
work/venv/bin/python scripts/verify_site_login_crashes.py
```

The verifier accepts an explicitly installed signed CLI through its documented override. Local provider and workspace configuration are not included in this source snapshot.
