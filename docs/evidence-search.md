# Indexed evidence queries with capture context

`evidence.search` returns account-authorized event metadata plus bounded context about the captures represented by the page. A filtered event list alone does not establish capture completeness. Event order, filters, redaction and raw-artifact permissions remain in effect. Public pagination now uses an explicit continuation cursor so byte- or scan-limited pages cannot be mistaken for completion.

## Query and context contract

The existing `events`, `limit_max`, `raw_access` and explanatory `coverage` fields remain. `pagination` supplies `next_after`, `has_more`, `stop_reason`, `scanned_candidates`, `returned_events`, `event_bytes`, `max_event_bytes`, `max_scanned_candidates`, `journal_read_bytes`, `max_journal_read_bytes` and the effective event `limit`.

A public page admits at most 200 events (default 100), 7 MiB of serialized event-array JSON, 32 MiB of journal reads and 4096 inspected candidates from the smallest applicable account-scoped posting. Stop reasons are `event_limit`, `byte_limit`, `scan_limit`, `read_limit` or `exhausted`. The byte measurement includes event-array brackets and separators; capture context and the API/MCP envelope are additional bounded metadata, and MCP JSON-string encoding can expand the wire representation. A single journal event is already limited to 4 MiB, so every valid event fits a fresh page.

Continue with `after=pagination.next_after` whenever `pagination.has_more` is true, **even when the returned event list is empty or shorter than the requested limit**. The cursor includes inspected nonmatches. A candidate deferred for the journal-read budget or a matching event deferred for output space is not consumed and will be considered on the next page. `has_more` means remaining candidates, not a promise of another match. Pages are independent snapshots; concurrent appends may appear on a later request, while deletions can remove pending rows. No stable snapshot or total-result count is claimed. Cancellation is checked during the scan.

```python
after = 0
while True:
    page = call("evidence.search", account_id=account, run_id=run, after=after, limit=200)
    consume(page["events"])
    if not page["pagination"]["has_more"]:
        break
    after = page["pagination"]["next_after"]
```

Clients that stopped on an empty/short page must adopt this cursor contract. The repository's Bench exporter and paging helpers have been updated and retain compatibility with older servers. Internal service evidence reads keep their previous selection semantics; the new public request budgets are not a claim that every internal analysis is bounded by these page limits.

Two fields describe coverage:

- `run_coverage`: up to eight distinct runs, with `run_id`, capture `state`, context `status`, a `coverage_query`, and the stored terminal `coverage` when available and at most 16 KiB.
- `coverage_context`: the capture-state observation time, run/byte bounds, `omitted_runs`, and an explanation of the context's scope.

Each context status has a specific meaning:

| Status | Meaning |
|---|---|
| `reported` | A detached copy of the durable coverage report is included. Inspect its modules, missing counts, dropped counts and limitations; this does not mean perfect capture. |
| `pending` | The capture is starting, running or stopping and has no terminal coverage yet. |
| `unavailable` | No coverage report is available, including interrupted captures without a final report or events without an associated durable capture record. This is not zero loss. |
| `omitted_size_limit` | The report exceeds 16 KiB. The response gives its size and event/drop counts, plus an explicit query for the full terminal coverage event. |

A requested known run retains its context even when the event kind, process filter or cursor yields no events. Context is restricted to that same account. Unknown or foreign run IDs disclose no context. Without a run filter, contexts follow first appearance on the event page; if more than eight runs occur, `omitted_runs` reports the number not included. Filter by a run ID to retrieve omitted context. The full `capture.coverage` event remains available through the existing evidence query permissions; raw artifacts still require a separate grant.

Events and capture state are sampled separately. A capture can finish between them. Coverage describes its capture, not the completeness of the selected page, current artifact retention, or an atomic capture snapshot. Deleting event evidence does not erase the existing durable capture-state record; this is unchanged from `capture.get` behavior.

## Index and durability

In-memory postings are scoped by account and exact event, run, action, kind, request, process, target, session and resource identifiers. Every query uses the smallest applicable posting suffix after its sequence cursor, then checks all requested filters. URL matching remains a substring scan over that candidate set. A URL/account query may require many public pages, but each page inspects at most 4096 candidates. Candidate count bounds inspections, not hard CPU time: field lengths and serialization work vary.

The JSONL journal remains authoritative; there is no separate index file or migration. Restart rebuilds postings from committed journal events. Append indexes only successfully written/synced events, using a detached copy of the serialized event so caller-owned maps and links cannot change indexed metadata. Duplicate action links create one posting per event. Run deletion and credential-material removal rebuild postings after the journal replacement. Credential removal aligns memory with a committed rename even if the subsequent directory sync reports a durability error.

Index binary search requires strictly increasing committed sequences. Startup now rejects zero, duplicate or decreasing sequences and invalid event/scope IDs, preserving the original journal for inspection. Existing monotonic sequence gaps from failed appends and deleted runs remain valid. Sequence exhaustion refuses append instead of reusing a cursor. Unterminated-tail quarantine and protected-artifact encryption retain their existing behavior.

Event payloads now remain in the journal. Memory retains event headers, account-scoped postings, record offsets/lengths and SHA-256 fingerprints. Selected records are read and decoded on demand; exact event references read only the requested record. Search refuses missing/truncated/extended journals and changed selected records instead of treating an I/O failure as an empty history. Fingerprints are rebuilt at startup from the authoritative journal; they detect changes since loading, not historical tampering or a signed chain of custody.

Deletion and credential-material removal stream one checked event at a time to a private replacement, then swap headers/offsets/postings after rename. Producer failure preserves the previous journal; a post-rename directory-sync failure aligns memory with the installed file while reporting the durability error. Old and replacement metadata coexist during a rewrite, and operations remain serialized under the store lock. Startup still parses the entire journal. Headers, links and postings require memory proportional to retained evidence; this is not a disk index, bounded total-memory engine or distributed store.

## Verification

Run the controlled catalog fixture on port 7320, choose a new output path for the verifier report, then:

```sh
WORKFLOW_TEST_GO="$PWD/work/tools/go/bin/go" GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go test -race ./...
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go vet ./...
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -race -o work/workflow-search ./cmd/workflow
TOOLIFY_EVIDENCE_DIR="$(mktemp -d "$PWD/work/evidence-query.XXXXXX")" && \
  work/venv/bin/python scripts/verify_processes.py --binary "$PWD/work/workflow-search" --output "$TOOLIFY_EVIDENCE_DIR/report.json"
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go test ./internal/evidence -run '^$' -bench '^BenchmarkEvidenceSearch$' -benchtime=300ms -count=3
```

Contract tests compare indexed results against the previous linear semantics over mixed accounts/runs, filters, cursors, deletion and restart. They also cover caller mutation, duplicate links, removed credential-artifact references, invalid journal order, coverage detachment, pending/interrupted state, empty pages, foreign scope and context size/count bounds.

The real Cua verifier checks pending coverage while a capture is open, complete context on empty filtered pages, equality with the durable capture record, process-filtered MCP context, restart persistence, and deletion isolation. It also exercises real browser helpers, exact Bench event roundtrip, three fresh UI/Go validation cases, cookie handoff/recovery and a saved run after restart. This uses an existing agent-authored workflow as regression source.

The real verifier exercised six captures and three saved/recovery/restart jobs, with three fresh validation cases. Its discovery run checked browser process events through exact Bench save/reload. Coverage checks passed for live, completed, empty-page, foreign-account, MCP and restarted queries.

Synthetic query benchmarks are environment-specific; collect and report new measurements for the exact source, dataset and host being evaluated.

## Bounded-page verification

`internal/evidence/page_test.go` checks exact results against the prior filter semantics, a sparse query whose first page is empty, a byte-limited short page, detached results, cancellation, account isolation, deletion and restart cursors. `scripts/verify_evidence_pages.py --binary /absolute/path/to/workflow` uses a separately seeded **synthetic** private journal to test the same boundaries through API, MCP and CLI. It is not a real-collector or production-throughput claim.

The separate real Cua regression uses `scripts/verify_processes.py --binary /absolute/path/to/workflow --output /absolute/path/to/new-report.json`; choose a new output path for each run. It exercises capture, source/process provenance, scoped coverage, cursor consumers, exact Bench roundtrip, fresh protected Go comparisons, authentication recovery and restart. Public page budgets are separate from storage retention: payloads now live on disk while headers and postings remain in memory, and startup/rewrite work remains proportional to retained evidence.

The bounded-page implementation passed nine synthetic API/MCP/CLI boundary checks, including a large CLI response, and eight query-contract checks within a separate actual Cua regression. That real run preserved captured events through Bench and matched three fresh protected Go outcomes, including authentication recovery/restart checks. Full race/vet gates passed. Configuration smoke checks and deployment checks were also performed.

## Disk payload verification

`internal/evidence/journal_test.go` exercises checked reads, changed same-size records, missing/truncated journals, CRLF offsets, streamed deletion/credential removal and empty-page continuation after the 32 MiB read budget. Existing recovery, retention and key-rotation tests remain part of the full suite. `scripts/verify_disk_evidence` measures retained Go heap after GC for 128 MiB of synthetic payloads and checks paging, exact scope, key rotation, handoff removal, deletion and restart. This measurement excludes peak heap, RSS and filesystem cache. Public boundary verification also covers a large sparse query through API pagination. Real Cua/Go results are recorded separately.

The disk-payload implementation passed full race/vet gates and the actual Cua/process/Bench/Go regression, with fresh protected Go comparisons and query-contract checks. Its synthetic 128 MiB fixture measured retained Go heap after two GC cycles and passed six storage checks. This is a payload-retention measurement, not a general memory bound.

The disk-payload implementation passed synthetic public API/MCP/CLI checks, the Cua/process/Bench/Go regression, configuration smoke checks and deployment checks. Full race/vet gates passed. The full project remains active; metadata/index scaling, production authentication and broader platform support are still open. Remote Android work remains local validation only.
