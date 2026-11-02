# Controlled write approval and reconciliation

This implements one bounded authenticated JSON POST to a controlled IPv4 loopback application. It is not general production transaction support. The application's contract must provide provider-side idempotency and an independent read-only receipt lookup. Public-network writes, arbitrary bodies/headers, multiple writes per run, automatic retries and write schedules are unavailable. Browser discovery actions are still outside this approval mechanism; use controlled tasks and separately authorized interactions.

## Fixed operation contract

An owner creates an immutable environment rule, for example:

```json
{
  "id": "reservation.create",
  "url": "http://127.0.0.1:7321/reservations",
  "method": "POST",
  "network": "loopback",
  "read_only": false,
  "auth": true,
  "max_calls": 1,
  "max_response_bytes": 4096,
  "write": {
    "verify_url": "http://127.0.0.1:7321/receipts",
    "fields": {
      "sku": {"required": true, "max_bytes": 5, "pattern": "P-201|F-301"},
      "quantity": {"required": true, "max_bytes": 1, "pattern": "[1-3]"}
    }
  }
}
```

Every write field is required. There are 1..16 bounded string fields; unknown fields, missing fields, values outside declared limits, query parameters and additional operations are refused. Workflow input must be exactly those fields, with at most 12 KiB of serialized JSON so its broker envelope fits the 16 KiB request budget. The workflow declares `read_only:false`, `requires_auth:true`, `transport:"broker"` and exactly one operation. The service enforces agreement between the workflow and the owner rule. Regex and byte limits express this narrow contract; they are not a general money/quantity/recipient policy engine.

The broker sends JSON with only approved fields, the independently verified account cookie, and `Idempotency-Key: <job-id>`. The process receives only the broker URL/token. A process cannot select the key, cookie, destination, headers or receipt endpoint. An example request from Go is `{"operation":"reservation.create","body":{"sku":"P-201","quantity":"2"}}`.

The provider must atomically apply idempotency with the effect, scope receipts to the authenticated identity, and return authoritative committed outcomes from `GET /receipts?idempotency_key=<job-id>`. A valid receipt has exactly:

```json
{
  "idempotency_key": "the-job-id",
  "identity": "fixture-alice",
  "status": "committed",
  "fields": {"sku": "P-201", "quantity": "2"}
}
```

The service cannot infer these semantics from endpoint names or HTTP status. The controlled fixture implements them using SQLite commits and a unique key. No production provider has been validated.

## Review and execution

`workflow.run` saves a `needs-approval` job without starting a workflow process or submitting a request. Its `approval_plan` binds the job, account and revision, expected identity, environment, version, source/binary hashes, exact input, full operation policy and ten-minute expiry. Write validation also returns pending jobs, one per fresh case; it never silently runs writes.

The owner reviews the plan in the local console or through `job.get`, then calls `job.approve` with `account_id`, `job_id` and the exact `plan_digest`. This operation cannot be delegated to a principal. The owner bearer token is the authority: the service does not attest that a human clicked, and an agent given that token has owner powers. Use separate principal credentials for agents.

The service rechecks the creator's API and HTTP operation grants, account revision, unchanged workflow/input, expiry and unresolved equivalent submissions both before launch and immediately before sending. It persists approval and submission intent, synchronizes the file, atomically renames it and synchronizes the parent directory. Only then may the POST leave the broker. Tests reload saved state at simulated submission/receipt crash points; this is not a hardware power-loss or distributed exactly-once guarantee.

Each broker instance accepts at most one attempt. It refuses redirects, uses a fresh transport without connection reuse, and disables request-body replay. Even a successful POST response must be followed by the independent receipt GET. Receipt key, identity, committed status and all fields must match exactly. The verified receipt is saved before returning to Go; Go output alone is never evidence of a committed write.

## Uncertain outcomes

| State | Meaning and next action |
|---|---|
| `needs-approval` | No submission yet; owner reviews the immutable plan. Expired plans require a new job. |
| `needs-sign-in` with no transaction | Pre-submission identity check failed. Takeover and Continue recover identity, then a fresh owner approval is required. |
| `needs-reconciliation` | Submission intent exists and the effect may have committed. Use `job.reconcile`; do not submit again. |
| `reconciled` | An independent receipt confirms the submission. Original Go output was not recovered; the whole workflow is not marked completed. |
| `completed` | A saved verified receipt and successful Go output exist. Validation additionally requires an exact fresh Cua outcome match. |
| `failed` or `canceled` with a verified transaction | Execution/validation failed or was canceled, but the receipt still confirms an effect. Inspect the transaction before planning new work. |

`job.reconcile` performs only receipt reads, under the environment lease and freshly verified identity. Missing/404/pending/mismatched receipts remain uncertain; absence does not prove there was no effect. There is no automatic retry or “assume failed” override. Equivalent unresolved submissions (same account, identity, URL and fields) block replacement jobs, even across workflow versions. This check does not infer broader business equivalence between differently expressed requests.

Cancellation, authority changes and restart preserve submitted intents as `needs-reconciliation`. Disconnect still erases executable handoff material; reconnect and sign-in are needed before checking receipts. `job.takeover`/`job.continue` can recover an uncertain job's identity; Continue then checks its receipt, never re-executes Go. Wrong identities are refused. Recovery attempts remain bounded. A fresh capture and `auth.handoff` remain available if that bound is exhausted.

A receipt alone cannot promote a failed/interrupted validation run, because it does not recover the missing Go result. At least two distinct approved cases with fresh Cua expected outcomes and successful exact Go outputs are required. Up to twenty latest distinct write-validation inputs are retained in version metadata; their individual jobs retain provenance as well.

## Reproduction

Start the program as in README. In another terminal, start the local test application:

```sh
mkdir -p work/transaction-check
work/venv/bin/python examples/transactions/server.py --db work/transaction-check/fixture.sqlite
```

Then run:

```sh
work/venv/bin/python scripts/verify_transactions.py
```

The harness creates seven fake reservations: one Cua discovery example, two fresh Cua baselines, two individually approved Go validation cases, one ordinary approved Go run and one intentionally uncertain run. These are explicitly disposable local test effects, not production benchmarking. It verifies no submissions occur before approval, hides the committed receipt, refuses a replacement, expires the cookie, rejects the wrong identity, recovers the right identity, reconciles without any additional POST, and observes the same receipt through fresh Cua UI. The checked-in Go example was authored from observed evidence; the harness reuses it and is not a general authoring system.

`WORKFLOW_URL` and `WORKFLOW_TOKEN` select an isolated test service if desired. Reports contain IDs, scoped evidence and fake transaction data, not session cookies. The fixture's fault endpoints are test controls excluded from workflow authority. Stop the fixture when testing is complete. Full native/cross-platform/production authentication work remains open.
