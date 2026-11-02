# Completion audit access and write health

The owner can retrieve bounded audit metadata through `audit.query` and inspect
the live writer through `audit.status`. API, MCP (`audit_query`, `audit_status`)
and CLI use the same service authorization. Neither operation can be delegated
through account grants. Retrieval includes all accounts unless an exact account
filter is supplied, so it remains an owner operation.

Each service call records its completion time, authenticated principal, requested
operation/account and whether the call returned an error. Well-formed requested
run, job, version and event references are retained. Worker-return records add
job/version/capture IDs and the observed job state for routine and scheduled
execution. A successful `workflow.run` call means admission returned successfully;
inspect its job and worker observation for execution state. A worker observation
is not an independent business-outcome check or proof of state persistence.

The public projection excludes arguments, inputs, outputs, errors, credential
values, token fingerprints and maintenance payloads. Existing private log records
are not rewritten. Some historical records have no success flag or principal;
absence is returned as such rather than inferred. Identifiers remain metadata,
not independently verified claims about resources named in failed requests.

## Queries

```sh
work/workflow call audit.status <<'JSON'
{}
JSON
work/workflow call audit.query <<'JSON'
{"account_id":"example","operation":"workflow.worker","limit":50}
JSON
```

The CLI defaults to the local service at port 7317 and its private owner-token
file. Use `--url` before the operation for another service, and
`WORKFLOW_TOKEN` for an explicitly selected credential. The Python helper also
accepts `WORKFLOW_URL`. Never put an owner token in source or a checked-in
command. See the README for the service and client launch instructions.

`audit.query` accepts exact `account_id`, `principal`, `operation` and boolean
`success` filters, a `limit` of 1–100 (default 50), and `after`. Supply the returned
`next_cursor` as `after` with the same filters until `has_more` is false. Empty
pages may have a continuation. Changing the page size is permitted. Each page
processes at most 1 MiB of log records; each record must fit within 8 KiB including
its newline. Oversized, incomplete, malformed or duplicate-key JSON records are
refused at their byte offset, rather than silently skipped.

Cursors are authenticated with a random in-memory key and bind the filters,
position and initial file length. Concurrent appends, including audit queries'
own completion records, do not extend that pagination sequence. Restart expires
cursors; start a new query to include later records. This is a fixed-length view
of an append-only file, not a cryptographic snapshot of its contents. Arbitrary
in-place edits by the OS account owner are outside the integrity guarantee.

## Durability and limits

Live writers, including owner-token rotation, share an audit mutex. Each append
checks a private regular file, stable file identity and a complete newline tail,
then syncs the file. Initial creation also syncs its parent directory. A known
file disappearing or being replaced is refused. A failed append fences further
appends for that service process and increments `failed_writes_since_start`.
`synced_writes_since_start` and `last_sync` describe successful writes in the
current process. Query/status health is measured before that call's own deferred
audit append.

Failure to log a completed operation does not turn its response into a retriable
business failure: doing so could repeat an already executed action. Inspect
`audit.status` for logging failures. Preserve and investigate the original log
before restoring it and restarting; no repair, truncation or replay occurs
automatically. Owner-token rotation retains its separate required intent-audit
gate before changing credentials.

Historical completeness is always explicitly unknown. Earlier ordinary writes
were not synced, unauthenticated HTTP refusals do not enter service calls, crashes
can occur before completion logging, and fenced writers leave gaps. There is no
universal write-ahead transaction log, tamper-evident ledger, cross-service
ordering, automatic rotation, retention policy or disk quota. Per-file reads are
bounded but serialize with appends. Offline key maintenance retains its separate
exclusive service-directory lock and historical record format.

## Reproduction

Start `work/venv/bin/python examples/catalog/server.py`, then run:

```sh
work/venv/bin/python scripts/verify_audit.py
WORKFLOW_TEST_GO="$PWD/work/tools/go/bin/go" GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go test -race ./...
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go vet ./...
```

The integration verifier owns a private service and real Cua browsers. It captures
catalog discovery, compares three fresh UI outcomes with saved Go, retrieves an
actual protected source artifact, executes a scheduled workflow, exercises
owner/delegated API/MCP/CLI access, resumes bounded queries, restarts, and injects
a private audit-path failure while preserving its original log. It checks the
main state, token and binary remain unchanged. Reports are
`outputs/audit-checks.json` and `outputs/audit-cua-go.json`. Synthetic tests cover
sparse scans, concurrent writers, malformed logs, replacement and disappearance;
they do not establish real power-loss durability.

The private runtime run passed all 15 checks on October 23, 2026, with three
fresh Cua/Go comparisons. Full `go test -race ./...` and `go vet ./...` passed
after the missing-file fix. Earlier verifier attempts requested an absent
optional screenshot, then a deliberately non-retrievable action-original
category, and exposed the Python helper's operation/filter name collision.
Those failed attempts are retained in `outputs/audit-first-attempt.json`,
`outputs/audit-second-attempt.json` and `outputs/audit-third-attempt.json`.
The corrected check retrieves an actual captured `Debugger.source` artifact;
no artifact permissions were widened. Exact-release verification may be run
with `--binary`, `--output` and `--fixture-output` to retain distinct reports.

Candidate-specific audit and deployment evidence must be collected and reviewed for the exact runtime being evaluated. Private deployment state and configuration are not included in this source snapshot.
