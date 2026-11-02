# Owner-imported bearer credentials

Accounts can use an owner-imported bearer credential for declared read-only HTTP broker workflows. The service verifies account identity independently, stores the material in the existing encrypted handoff store, and injects it only into authenticated operations on the fixed identity origin. Saved Go receives only its temporary local broker capability. This is not password management, OAuth authorization/refresh, a Cua Keyvault integration, or validated support for a real production provider.

## Reuse and storage decision

The initial component review in dependencies.md found usable Cua named profiles but no enabled standalone embedded vault. Keyvault readiness and delivery are deployment-specific and have not been established by the public validation described here; approved password delivery remains unverified (keyvault-login-coordination.md). This adapter reuses our encrypted account-scoped handoff store and existing revocation/retention mechanisms. It does not implement a general vault or bypass Cua's integration/license boundary. The local encryption key remains a private file; host compromise and backup erasure are not solved by this feature.

## Account and operation contract

Create the immutable account with `credential_mode: "bearer"`, `expected_identity`, and `identity_url` inside its environment origins. Omission preserves existing browser-cookie behavior. The identity URL must be an exact GET endpoint, without credentials, query or fragment, returning a bounded JSON object with a nonempty string identity matching the configured value. By default the identity is the top-level `identity` field. The owner may set `bearer_identity_claim`, an immutable path of 1..8 literal object keys, each 1..128 bytes without NUL/CR/LF. For example, `["data", "subject"]` selects `{"data":{"subject":"alice"}}`. Omission retains the default for existing accounts; explicit null, an empty path, and use outside bearer mode are refused. There is no fallback to another field, array indexing, wildcard matching or numeric coercion. Import and every later identity recheck use the same stored path, including after restart. Missing/non-string identities, duplicate JSON keys (including escaped duplicates), invalid UTF-8, trailing values and responses exceeding the parser budgets are refused. The HTTP body remains limited to 64 KiB and the final identity to 256 bytes. The owner must establish that this request is read-only and that the provider's identity assertion has the intended meaning.

Public identity requests require HTTPS and reuse the broker's public-address DNS checks, selected-IP dialing, TLS validation, disabled ambient proxy and redirect refusal. Literal `127.0.0.1` is an explicit local-test policy. There is no automatic fallback from public HTTPS to a private address, unrestricted identity expressions, or credential-bearing redirect.

Bearer accounts admit only authenticated, read-only `mode: "http", transport: "broker"` workflows. Each declared operation still requires the caller's API and HTTP-operation grants. Authenticated rules receive `Authorization: Bearer ...`; unauthenticated rules receive no key. Cookie/bearer mixing, direct credential delivery, writes, interactive/hybrid credential use and Android credential use are refused. Browser capture can still provide discovery and fresh outcome evidence; its cookies cannot replace the imported key.

## Private input and replacement

Use a private regular file (no group/other permission bits or symlink) containing one bearer token of 16..4096 bytes, optionally followed by a newline. Do not put the value in chat, source, shell arguments or command history. Obtain the current `account.revision` through `account.get`, then run:

```sh
work/workflow credential-import \
  --account ACCOUNT_ID \
  --secret-file /absolute/path/to/private-key-file \
  --expected-revision REVISION \
  --expires-in 86400
```

The CLI accepts only a literal-loopback HTTP service URL, disables proxies and redirects, and prints metadata only. It reads the owner token using the normal CLI mechanism. It does not delete the owner's input file; that file has its own retention policy. The owner-only API/MCP operation is `account.credential.import`; agents should direct the owner to private-file input rather than requesting secret text.

The import requires an idle account, a current revision and a lifetime of 1..7776000 seconds. The lifetime is a local maximum, not a claim about the provider's expiry. Active calls, jobs, environment leases and unresolved cleanup prevent replacement. The account is fenced while the independent identity request runs. Wrong identities and stale revisions leave the existing credential unchanged. A successful atomic state replacement increments the account revision and retires older executable handoff material from the encrypted journal. A pre-rename state-write failure preserves the old credential and removes the candidate. A post-rename durability/cleanup failure reports that installation occurred; inspect status before retrying.

`account.credential.status` is owner-only and returns stored metadata without the secret. `stored` means a reference is installed, not that the provider currently accepts it. Identity is rechecked before each validation batch and each execution attempt. The broker checks the local expiry before every authenticated request and bounds in-flight requests by that expiry. Exact known bearer values and common base64/URL encodings are scrubbed from broker response bodies/content types and execution output; this is not a guarantee against arbitrary transformations by a hostile provider.

## Expiry, recovery and removal

A missing, expired, rejected or changed-identity credential leaves the job in `needs-sign-in`. For bearer accounts, `job.takeover` returns a private-file replacement instruction without opening a browser. Owner replacement preserves waiting read-only sign-in jobs. `job.continue` explicitly rechecks identity, current grants and existing retry limits before resuming the same job. The operator console shows private-file replacement guidance and a Continue control for these jobs; it does not ask for a provider key in the browser. Import itself never replays work or changes a selected workflow release.

`account.session.clear` and `account.disconnect` use the existing cancellation/drain lifecycle and erase executable handoff artifacts. Reconnect does not restore a cleared key. Clearing locally does not revoke a token at its provider. Retention protects an unexpired installed credential; expired/unreferenced material follows the existing retention policy. Raw authentication artifacts remain inaccessible through `evidence.artifact`, including for otherwise authorized artifact readers.

## Reproduction and measured scope

```sh
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -race -o work/workflow-credentials ./cmd/workflow
work/venv/bin/python scripts/verify_credentials.py
WORKFLOW_TEST_GO="$PWD/work/tools/go/bin/go" GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go test -race ./...
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go vet ./...
```

The verifier generates fixture keys in private scratch files, starts a private loopback provider/service, and performs real Cua sign-in and three fresh catalog outcomes. Ordinary Go runs through the bearer broker, with explicit checks that account credentials are absent from its environment. It verifies delegated-key-access refusal, wrong identity, active-work/stale-revision replacement refusal, server-side expiry, same-job recovery, restart, delegated MCP execution and local clearing. A separate direct Cua console session verifies key-replacement guidance and the Continue control, then observes the completed result; provider keys never enter that browser. A second account accepts its own independently verified identity and remains inaccessible to the first account's agent. State/journals/raw artifacts are scanned for plaintext fixture keys both while credentials are installed and after clearing; outputs contain metadata only. The report is `outputs/bearer-credential-checks.json`.

Unit tests additionally exercise origin/mixed-credential refusal, unauthenticated-operation isolation, echo scrubbing, identity redirect/body limits, failed state replacement, retired-material removal, account-scoped raw access, expiry, private-file permissions and CLI redirect refusal. Public HTTPS transport is shared with the previously measured unauthenticated public-provider path, but no real authenticated public provider or production account has been supplied or tested. Provider contracts requiring arrays, numeric IDs, transformed claims, arbitrary API-key headers, OAuth refresh, passwords, automatic sign-in and consequential actions remain work.

The header grammar follows [RFC 6750 section 2.1](https://www.rfc-editor.org/rfc/rfc6750.html#section-2.1). The implementation adds local size limits and supplies only the header-based use of an already-issued token.

### Declared bearer identity path verification

```sh
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/workflow-bearer-identity ./cmd/workflow
work/venv/bin/python scripts/verify_credentials.py \
  --binary "$PWD/work/workflow-bearer-identity" --nested-identity --socks-proxy \
  --output outputs/bearer-identity-cua.json
```

The real Cua/Go lifecycle passed with a nested identity and an unrelated top-level decoy. Wrong, missing and duplicate identity fields paused jobs before any catalog request. The declared path remained immutable and persisted across restart. Three fresh UI/Go comparisons, proxy routing for identity and saved execution, private-file CLI import, account separation, expiry/replacement, actual operator-console Continue, delegated MCP execution and clearing passed. The report binds this evidence to the tested binary SHA-256. These are controlled loopback provider checks, not production authentication certification.

Identity JSON decoding is shared with cookie identity checks: ambiguous duplicate keys are now rejected there too. Existing top-level bearer accounts retain their default path. Full race/vet results are recorded in `outputs/bearer-identity-race-tests.txt` and `outputs/bearer-identity-vet.txt`.
