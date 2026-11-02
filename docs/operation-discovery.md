# Evidence-linked operation discovery

`operations.discover(account_id, run_id)` provides observations and inferred relationships for the agent that authors Go. It does not generate source, execute a dependency graph, grant HTTP authority, infer native APIs, or certify causality. The owner still configures operation permissions, and authored workflows still require fresh Cua outcome validation.

## Returned evidence

Candidates group Fetch/XHR requests by exact method and endpoint path. Existing `observed_parameters` and `variable_parameters` expose bounded redacted query examples. New `observed_fields` describe scalar query/JSON-body paths, observed types, occurrence counts, distinct-value counts and variation across captured requests. JSON Pointers escape `~` and `/`; repeated query values have indexed paths such as `/q/0`. These are observed leaves, not a complete schema or proof that fields are required. Empty containers, unsupported/non-JSON bodies and unsampled array elements are not inferred.

`dependency_candidates` match a response body's string leaf to a later request's JSON-body or decoded query value. Each candidate includes:

- Source and target operation names, source JSON Pointer, and target location/path.
- `status: "inferred"`, an explicit matching basis, and the number of distinct matched values.
- References to the source request, response metadata, extracted body and target request for each retained observation.
- Source-clock ordering basis. Journal receipt order is not used as a proxy for application execution order.

The matcher uses only ordinary redacted events. It never decrypts raw artifacts or inspects cookie/header values. Matched values are not copied into dependency records; existing query examples remain available under the ordinary evidence policy. Redaction recognizes known keys/patterns, not every possible secret in arbitrary text.

## Matching constraints and uncertainty

Matches require the same account, environment, capture run, nonzero process ID and CDP target/session, unambiguous request IDs, a successful 2xx response with captured JSON, and compatible CDP monotonic timestamps showing the source response before the target request. A request ID reused for redirects or duplicated phases is excluded conservatively. Missing source clocks do not fall back to host timestamps. In the page and dedicated-worker collectors, `process_id` identifies the Cua-owned browser process; it does not attest the renderer, network helper or thread that executed a request. This is a capture-scope boundary, not native process causality.

Only exact strings of 8..256 bytes are matched. Short IDs, numbers, booleans, headers, credentials removed by redaction, transformed values, dynamic path segments and cross-run relationships are excluded. Standard URL query decoding is applied. These exclusions reduce ambiguous matches but also produce false negatives; a missing candidate is not evidence that no dependency exists.

Several producers can contain the same value. All qualifying candidate relationships within the bounds remain inferred; the analyzer does not silently select a causal producer. Response-body extraction may reach the journal after the dependent request. The earlier response metadata supplies ordering, but it does not prove exactly when the body became available to the application. Action IDs retain their original inferred proximity meaning.

The agent must inspect these references, compare changed inputs, identify meaningful outcomes, author the appropriate implementation and validate suspected prerequisites. Tests against a controlled fixture can establish that fixture's behavior; they cannot establish universal request causality or safe replay against a different provider.

## Budgets and coverage

The service reads at most 2,000 events of each relevant kind (request, response, body), 6,000 total events and 8 MiB of serialized redacted evidence. Pages contain ten events to limit transient copying. These are live, best-effort reads; stop capture to flush pending body extraction before relying on completeness. A limit on one kind still permits reading the other kinds within the global budget.

Analysis limits include 64 operations; 64 scalar fields per operation; 16 request references and action IDs per operation; 64 query keys with eight examples of at most 256 bytes each; and bounded field names/paths. JSON traversal has depth six, 64 object members, eight array elements, 128 leaves and 512 visited nodes per body/query tree. Response indexing keeps at most 8,192 fields and 16 possible sources per value. Output includes at most 64 dependency relationships and eight evidence matches per relationship.

`omitted` reports exclusions and exhausted budgets, including unavailable/unsuccessful response bodies and redacted fields. `truncated` signals a partial result from either read or analysis exclusions. `capture_state`, `capture_active` and `capture_coverage` describe the authorized run when available. Coverage from another account is never returned. Missing capture metadata is reported as unavailable.

No new runtime dependency is introduced. The earlier Wiretrace assessment informed the bounded scalar-match approach; the implementation uses the program's own redacted Go evidence model and source-clock rules. Wiretrace's Python runtime and generated MCP server are not adopted.

## Controlled end-to-end check

Start the service, then the read-only fixture:

```sh
work/venv/bin/python examples/lookupchain/server.py
```

Run:

```sh
work/venv/bin/python scripts/verify_operation_discovery.py
```

Cua performs two searches. Each `/api/select` response returns a different public `selection_id`; the browser supplies it to `/api/result`. Discovery reports the matching JSON/query locations and both sets of source references.

The checked-in agent-authored Go program obtains the identifier anew on every execution. Three fresh Cua inputs in a different capture are compared with brokered compiled-Go results. The harness then expires every selection, verifies that an ID from discovery receives HTTP 410, and confirms that the normal saved workflow still succeeds with exactly one select and one result call. Lookup IDs carry no account authority, and the expiry endpoint is a controlled test facility excluded from workflow permissions.

This harness reuses source authored after observing the application; it is not a deterministic trace-to-code compiler. The report includes discovery candidates, fresh validation evidence, the stale-ID check and the saved job. Native IPC/function discovery, transformed-value relationships, richer schema inference and broader collectors remain unfinished.

Protected non-browser HTTP proxy originals have a separate explicitly granted analyzer: `operations.network.discover`. It preserves actual proxy scope and source-time semantics without inventing CDP process IDs or events. See network-operation-discovery.md for bounds and privacy/attribution limits.

## Comparing completed captures

`operations.compare(account_id, run_ids)` compares two to four distinct completed browser captures from the same account and immutable environment. It uses ordinary redacted evidence and the same account grants as other discovery tools; an explicit grant list must include `operations.compare`. Foreign, unknown, running, interrupted or unresolved captures are refused before reading their evidence. The operation is available through API, MCP (`operations_compare`) and the generic CLI.

Each exact method/endpoint group lists the runs in which it was observed and the runs in which it was not observed. Scalar query and JSON request-body fields report types, counts, up to four request references per run, and groups of captures with equal observed value sets. Patterns distinguish `same_observed_value`, `differs_between_captures`, `varies_within_capture` and `insufficient_observations`. No scalar examples or internal value hashes are returned. Ordinary endpoint paths and field names remain visible under the evidence policy.

A varying field is not automatically an input parameter. Agents should compare controlled repeated inputs and changed inputs: a query field may repeat with the same task input while a session-specific lookup identifier changes every time. Equality and variation describe the retained observations only; the comparison does not attest that inputs were controlled or sessions were independent.

Dependency groups align the existing inferred relationships across captures while retaining separate run-local request/response/body references and source-clock ordering. A response in one capture is never joined to a request in another. A recurring relationship strengthens the evidence for an experiment; it does not verify necessity, causality, replay safety or workflow authority. Agents still author the Go implementation and validate fresh outcomes and suspected prerequisites.

Each run contributes at most 1,500 events (500 per kind) and 2 MiB of serialized evidence. The report includes per-run capture coverage (at most 16 KiB), inspected event/byte counts, read limits and analysis omissions. Comparison output admits at most 32 operations, 64 fields per operation/256 overall and 64 dependency groups, with a final 2 MiB comparison-JSON cap. Budget exclusions are explicit; oversized final output is refused. Missing observations can reflect capture loss, redaction, sampling or deletion. Completed capture metadata does not prove retained evidence completeness. Runs are read separately and concurrent deletion can remove observations.

Reproduce the private local integration with:

```sh
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -race -o work/workflow-operation-compare ./cmd/workflow
work/venv/bin/python scripts/verify_operation_compare.py --binary "$PWD/work/workflow-operation-compare"
```

The verifier owns its loopback fixture and service. Real Cua performs three distinct captures with repeated and changed inputs, then the API/MCP/CLI compare observed query equality and fresh lookup IDs. The existing agent-authored two-call Go source cites those observations and is validated against three fresh protected UI outcomes. Expiring the fixture IDs tests that saved execution obtains the prerequisite anew. Delegation, foreign/active capture refusal, restart persistence and evidence deletion are checked separately. This is a controlled regression, not an automatic source generator or production-provider result.

The operation-discovery implementation passed local integration checks across discovery captures and fresh Go comparisons, including an expired prerequisite, successful fresh prerequisite acquisition, API/MCP/CLI parity, delegation, restart and evidence deletion. Full race/vet gates passed. Configured-runtime and deployment checks also passed, including comparison of existing service captures. The full brief remains unfinished; these observations do not establish generic causality or production-provider support.
