# Scoped browser-cookie handoff

The broker and saved HTTP Go runner accept a protected structured cookie list. Accounts can now opt into the public handoff path with `credential_mode:"scoped-cookie"` and an immutable `cookie_policy`. The default cookie mode retains its controlled-loopback behavior. The new path has actual local fixture validation; production provider semantics and HTTPS authenticated runtime behavior remain unverified.

Each cookie retains its name, value, domain, path, secure flag and optional expiry. Every authenticated request is confined to the exact verified origin, with path boundary matching, secure-only transport and expiry filtering. Applicable cookies are ordered by longest path first, preserving duplicate-name precedence across paths. Each request deadline is bounded by the credential lease and the earliest applicable cookie expiry. Known credential echoes are scrubbed from broker responses and Go output; this is not general data-loss prevention. Scoped cookie writes and receipt contracts are refused.

`VerifyScopedCookie` checks a declared GET identity endpoint through the broker's existing transport policy. It refuses redirects and requires a bounded JSON response with a nonempty string at an exact object-key path, for example `user.subject`. Public HTTPS rules retain TLS certificate verification and public-peer address restrictions; explicit loopback rules support local fixtures. This interface does not establish that a production provider's endpoint, identity meaning or cookie selection is correct.

The private CDP `CookiesForURLs` query accepts at most 33 same-origin URLs, allowing the coordinator to retrieve cookies applicable to an identity endpoint and declared operations. Cookie values are private coordinator material, not returned as discovery evidence. The service selects each exact name/domain/path tuple once, ignores unrelated cookies and refuses missing, ambiguous, expired or partitioned selected cookies. Public HTTPS requires Secure cookies. The stored lease expires no later than any selected cookie, including cookies used only by an operation.

## Public account policy

After creating a browser environment with declared same-origin authenticated read-only HTTP rules, create its account with a policy such as this local fixture configuration:

```json
{
  "id": "catalog-account",
  "environment_id": "catalog-browser",
  "credential_mode": "scoped-cookie",
  "expected_identity": "fixture-alice",
  "identity_url": "http://127.0.0.1:7320/api/whoami",
  "sign_in_url": "http://127.0.0.1:7320/private",
  "cookie_policy": {
    "cookies": [{"name": "fixture_session", "domain": "127.0.0.1", "path": "/"}],
    "identity_claim": ["identity"],
    "lifetime_seconds": 600
  }
}
```

Selectors contain metadata only. Cookie values come from the owned browser through private CDP. Identity and operation URLs use the existing broker's public HTTPS or explicit loopback transport policy. The lifetime is 1–600 seconds and `identity_claim` is a path of 1–8 exact object keys. Sign-in, when configured, must share the identity origin. Every authenticated operation must have at least one applicable selector and every selector must have a declared identity or operation use.

`auth.handoff` accepts account and run IDs, independently verifies the expected identity, encrypts the selected material, and atomically installs its reference with any completed login status. Per-call credential, endpoint or policy overrides are refused. The reference and protected material bind account revision, environment/identity/rule policy hash, identity and expiry. Validation and execution reload and reverify that binding. Changing account access or revoking a principal invalidates the old revision's session; owner credential status reports `requires-new-handoff`. Recovery uses the existing explicit takeover and same-job continuation path. Spaces saved-password coordination admits this mode, but an empty provider still refuses before creating an attempt.

Scoped-cookie accounts admit authenticated read-only HTTP broker, interactive/Cua and hybrid workflows. Direct HTTP and consequential workflows remain refused at creation and execution authorization. Interactive and hybrid workflows additionally require a named profile, same-origin sign-in and declared pages, immutable UI policy and explicit interactive-operation grants. Hybrid workflows require both UI and HTTP grants. The public API, CLI and MCP expose the same policy and metadata boundary. This does not introduce a separate credential import operation or automatic password/challenge handling.

## Interactive and hybrid execution

The existing interactive runner rechecks browser identity before each admitted Cua action and around its final protected outcome comparison. Scoped-cookie accounts now use their configured claim and selected cookies for those checks. All declared pages and sign-in remain on the identity origin; public HTTPS policy admission is supported, but actual production-provider browser behavior remains unverified.

The hybrid runtime resolves structured credentials immediately before each authenticated HTTP operation. It passes cookie metadata and the verified lease to a private single-use broker instead of flattening cookies. The broker retains path, secure and expiry restrictions. Credential reacquisition cannot reset the runtime's cumulative operation budgets. Missing, mixed or expired credentials require sign-in recovery, including expiry during an in-flight response. Neither the cookie values nor the private HTTP broker token enter the saved Go process.

Recovery retains the same exclusive Cua browser and requires explicit continuation after the expected identity is verified. The Go program restarts from its entry point under the existing read-only policy. Canceling a paused job now gives browser and Spaces registration cleanup a bounded opportunity to finish before canceling its control context; a stuck action still triggers cancellation after five seconds. Unverified cleanup continues to fence reuse.

`scripts/verify_scoped_browser_modes.py` builds a private service and signed provider, then runs the existing public hybrid and interactive lifecycle verifiers in scoped-cookie mode with Spaces-owned browsers. It also runs three fresh direct-driver browser/Go comparisons. `WORKFLOW_TEST_BINARY` can select a candidate binary.

The first hybrid run exposed premature control-channel cancellation after graceful browser exit. That failed check is not counted as passing lifecycle evidence; subsequent validation exercised the corrected behavior.

## Measured validation

Run from this repository with the pinned local dependencies and catalog fixture available:

```sh
work/venv/bin/python scripts/verify_scoped_cookies.py
WORKFLOW_TEST_GO="$PWD/work/tools/go/bin/go" GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go test -race ./...
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go vet ./...
```

The verifier uses a separate signed Spaces provider and tracked browser runtime, a local HTTP fixture, private evidence storage and a private product service. It does not initialize Keyvault or request password delivery. The fixture sets two real HttpOnly cookies with the same name and different paths. Actual CDP metadata supplies both cookies to an independent nested identity check and the sandboxed agent-authored Go example in `examples/scopedcookies/workflow.go`.

Ten runtime checks cover browser metadata, mixed-origin query refusal, nested identity verification, three fresh Cua UI/Go comparisons, saved validation and held-out execution, direct-network/session isolation, tracked browser cleanup and a cookie-free report. The helper's fixture is controlled; it is not a production account. A separate regression runs three fresh direct-driver browser/Go comparisons through the existing public API. Cleanup was checked as part of the local validation.

The local validation included browser/Go checks, execution audits, a public browser/Go regression, and full source race/vet gates.

Unit contracts additionally cover malformed metadata, origin/port/protocol confinement, path boundaries, secure and expired cookies, duplicate-name ordering, mixed credentials, echo scrubbing, malformed identity responses and expiry during an in-flight response.

## Remaining boundaries

SameSite browser navigation context, partitioned cookies and Set-Cookie updates in the Go broker are not implemented. The explicit policy authorizes transfer to the exact first-party API origin; it does not emulate browser context rules. Interactive/hybrid execution can reacquire cookies already updated in the browser after independent verification; this is not an autonomous cookie refresh or OAuth flow. Each production provider still requires validation of identity meaning and selected operation credentials. Public HTTPS authenticated runtime behavior, production identity semantics, challenges and real approved saved-password delivery remain unverified. The earlier canceled vault setup is not retried.

## Public service verification

`scripts/verify_scoped_cookie_product.py` runs the public route against a separate signed Spaces provider and private product state. It uses real fixture sign-in through Cua, not a saved-password response stub. The checks cover three fresh protected UI/Go comparisons, provider expiry and wrong-account refusal, same-job recovery, protected reference metadata, CLI and MCP schema, restart execution, revision invalidation, delegated-job recovery and revocation, override refusal, empty Keyvault refusal without an attempt, the direct-driver regression, process cleanup and main-service preservation.

Full source race/vet gates were also run. Unit contracts cover invalid selection/policy, partitioning, public Secure enforcement, saved-session binding, restart and provider identity changes. Additional synthetic CDP fault tests verify that a failed state-file commit and an account-revision race preserve the previous live reference. These unit fixtures do not substitute for actual browser validation or production-provider validation.

The verifier accepts a separately selected candidate binary. Deployment-specific configuration and private operational observations are not included in this source snapshot.

## Interactive/hybrid release verification

Candidate-specific results must be verified against the exact source and runtime being evaluated. Local deployment and private provider state are not included in this source snapshot.
