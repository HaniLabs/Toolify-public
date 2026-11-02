# Protected outcomes from ordinary browser text

An immutable browser `interactive_policy` can declare `text_outcome` to validate pages that display labelled text and numbers rather than JSON. The coordinator reads protected Cua semantic snapshots. The owner supplies the field mapping; the agent still authors ordinary Go from observations. No trace compiler, injected page script, DOM selector engine or replacement interaction framework is added.

```json
{
  "text_outcome": {
    "page": "catalog",
    "fields": {
      "query": {"prefix": "Query: ", "type": "text"},
      "matches": {"prefix": "Matching products: ", "type": "integer"},
      "total_stock": {"prefix": "Total stock: ", "type": "integer"}
    }
  }
}
```

This field belongs inside the existing read-only `interactive_policy`, alongside its pages, controls and call budgets. The named outcome page must exist in that policy. A visible page containing `Query: green`, `Matching products: 1` and `Total stock: 12` projects to `{"query":"green","matches":1,"total_stock":12}`. Expected output and actual saved Go output must match the entire object; extra keys or different types do not match.

## Exact contract

Field names are path-safe operation-style identifiers of at most 64 bytes. Each of 1–16 scalar fields selects exactly one main-frame, in-viewport Cua content node by an exact nonempty prefix and optional suffix. Fields must select distinct nodes. Prefixes are unique and at most 200 bytes; suffixes are at most 200 bytes. A selected node is at most 4096 bytes. Text between the prefix and suffix is retained exactly, including whitespace. Empty text values are allowed.

Integers must use canonical base-ten notation within −9007199254740991 through 9007199254740991, the exact integer range used by JSON comparisons. Signs on positive numbers, leading zeros, fractional notation, exponent notation and padding are refused. Currency, locale-dependent numeric formatting, floating point, boolean inference and arbitrary prose interpretation are not provided.

The evidence must come from the same account/environment and exact browser target, on the fixed outcome page. Hidden, child-frame, wrong-page, wrong-target, missing, duplicate and oversized selected results cannot establish completion. A JSON node cannot substitute for a configured text outcome. If `text_outcome` is absent, existing JSON behavior remains unchanged. The policy is copied into the interactive runtime; its contents participate in existing interactive and hybrid version-policy hashes. Environment/account mappings are immutable.

## Bounded ordered lists

A `text_list` or `integer_list` field selects all matching visible nodes in the order supplied by Cua. It requires `count_field`, naming a different scalar `integer` field in the same outcome, and `max_items` from 1 through 100. The independently observed count must be nonnegative, within that bound, and exactly equal to the number of matching nodes. A zero count produces `[]`. Missing, extra, hidden or offscreen items cannot silently pass as a complete list when the visible count includes them. Repeated values in distinct nodes are allowed; one node cannot supply multiple fields. Integer elements use the same canonical parsing as scalar integers. The entire encoded projection is limited to 64 KiB.

```json
{
  "page": "catalog",
  "fields": {
    "matches": {"prefix": "Matching products: ", "type": "integer"},
    "names": {"prefix": "Product: ", "type": "text_list", "count_field": "matches", "max_items": 10},
    "stocks": {"prefix": "Available: ", "type": "integer_list", "count_field": "matches", "max_items": 10}
  }
}
```

This projects separate ordered arrays. It does not infer a relationship between a name and stock node, establish table-row identity, scroll to accumulate items, or prove that the application's displayed count is correct. Owners must choose labels/counts appropriate to the task. Comparisons require the exact array order. Scalar policies retain their existing serialized representation because the new list options are omitted when unset.

## Lifecycle use

- **Interactive and hybrid workflows:** expectations use protected observations from a fresh active capture distinct from discovery. The coordinator executes each case and obtains its own fresh Cua observation afterward. Routine jobs also compare final output against a fresh observation. A program returning plausible JSON cannot conceal an ambiguous UI.
- **Read-only HTTP workflows:** validation reads protected observations from a completed fresh capture distinct from discovery, with a persisted exact browser target binding and resolved cleanup. It requires `evidence.artifact` permission. The captured UI expectations are compared with independent HTTP Go results; routine HTTP execution launches no browser. Captures made before target persistence was added cannot supply this new form of proof. This path is not a new write approval or transaction evaluator.
- **Natural-language tasks:** when this policy is configured, `expected` is the projected object. Completion requires `evidence.artifact` permission and the latest successful protected Cua snapshot. Wrong values and stale references are refused. No canned action plan is generated.

The mapping expresses the owner's interpretation of visible labels. It does not prove business semantics, offscreen content, asynchronous application consistency, production action success or arbitrary visual equivalence. Existing read-only UI assurance and authentication boundaries still apply.

## Verification

Start the controlled ordinary-text page:

```sh
work/venv/bin/python examples/textcatalog/server.py
```

Then run the public API verifier:

```sh
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -o work/workflow-text-outcomes ./cmd/workflow
work/venv/bin/python scripts/verify_text_outcomes.py
```

The page displays separate labelled paragraphs, with no JSON result. A hidden conflicting stock value tests exclusion; a deliberate duplicate visible label tests ambiguity. The verifier discovers `blue`, independently observes changed inputs `green` and `absent`, validates interactive Go, restarts the private service, validates a separate HTTP Go program from the completed text capture, and runs both on `notebook`. It rejects forged expectations and a duplicate-label routine outcome even when Go returns the expected value. A natural-language task rejects the wrong result and a stale snapshot, then completes from current protected evidence. Owned captures must complete without cleanup errors.

`outputs/text-outcome-checks.json` records the source versions, protected outcome references, validation results, jobs, restart and cleanup evidence. Unit tests additionally exercise strict integer parsing, distinct-node selection, policy mutation, frame/target/account/page boundaries, completed-capture binding and artifact permissions. This verifies the measured Cua Chromium/macOS path; general visual evaluation and other platforms remain work.


The list variant uses `examples/listcatalog/server.py` on port 7325. Build `work/workflow-list-outcomes` with the same command above and run `scripts/verify_list_outcomes.py`. It shares the lifecycle verifier, adding ordered names and integer stocks, a zero-result list, three fresh inputs, forged order refusal and an extra visible product with a zero count. The source was adapted after inspecting the actual Cua capture in `outputs/list-discovery.json`; the harness reuses that authored source. `outputs/list-outcome-checks.json` records the results. The service unit check separately verifies that hidden, offscreen and child-frame rows cannot satisfy the count.
