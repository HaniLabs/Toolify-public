# Typed workflow contracts

New workflow versions may declare `input_schema` and `output_schema` together. The agent authors these contracts alongside the Go source using captured evidence. They are stored in the version and returned by `workflow.get`; they are not inferred from example JSON. Versions without either field retain JSON-only checks. Adding a contract or changing its accepted values requires a new version through the product API.

This is an explicit bounded schema subset, not a complete JSON Schema implementation. Unknown keywords, references, unions and type coercion are refused. Both schemas are validated at creation and when the stored version is loaded. Each must be an object with exactly one supported `type`.

| Type | Supported constraints |
|---|---|
| `object` | `properties` (required, at most 64), optional `required`, mandatory `additionalProperties: false`. |
| `array` | One `items` schema; optional `minItems`/`maxItems`, bounded to 0..4096. |
| `string` | Optional `minLength`/`maxLength`, measured in Unicode code points and bounded to 0..65536. |
| `integer`, `number` | Optional inclusive `minimum`/`maximum`; exact decimal comparisons within the supported numeric domain. |
| `boolean`, `null` | Exact JSON types. |
| Scalar types | Optional `enum` with 1..32 distinct values of that type. Numeric equivalents such as 1 and 1.0 count as equal. |

Schemas are capped at 32 KiB, eight nested levels and 256 nodes. Typed values are capped at 1 MiB, 16 nested levels and 16,384 value nodes. Numeric tokens are at most 128 bytes, have decimal exponents between -308 and 308, and absolute value at most 9,007,199,254,740,991. Integer validation uses exact rational arithmetic, so a fractional value that would round to an integer in binary floating point is refused. API/MCP/CLI request parsing preserves number tokens before contract validation. These contracts do not force the authored Go source to use a particular numeric representation internally.

Contract validation parses raw JSON without duplicate object members or trailing values. HTTP/MCP/CLI envelopes still use Go's standard JSON object decoding before value admission, so this does not claim duplicate-key detection in the original wire envelope. No actual scalar value is included in contract error messages; errors identify the schema path and failed constraint. Property names and schemas are not secret storage.

For example:

```json
{
  "input_schema": {
    "type": "object",
    "properties": {"query": {"type": "string", "minLength": 1, "maxLength": 200}},
    "required": ["query"],
    "additionalProperties": false
  },
  "output_schema": {
    "type": "object",
    "properties": {
      "query": {"type": "string"},
      "count": {"type": "integer", "minimum": 0}
    },
    "required": ["query", "count"],
    "additionalProperties": false
  }
}
```

## Enforcement and execution

Inputs are checked before job creation, before schedule persistence and before write-approval preparation. Validation checks typed inputs and supplied expected outputs before entering platform-specific validation. The shared saved-Go runner checks inputs again before process launch and checks its final scrubbed output before publishing success; this path serves HTTP, application API, interactive and hybrid modes. Contract violations do not publish a successful output. A failure after execution cannot undo application/network effects; the existing consequential-action reconciliation rules still apply.

Successful validation records and release sealing also check the contracts. Failed execution can still retain a failed validation/audit record without pretending that an unavailable or invalid output satisfied the schema. Named releases and schedules resolve the stored version's contract, including after restart. Contracts constrain structure and values; they do not establish business correctness, authorization, complete discovery, or production-provider compatibility. Fresh protected outcome comparisons remain necessary.

## Reproduction

```sh
WORKFLOW_TEST_GO="$PWD/work/tools/go/bin/go" GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go test -race ./...
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go vet ./...
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -race -o work/workflow-contracts ./cmd/workflow
work/venv/bin/python scripts/verify_workflow_contracts.py --binary "$PWD/work/workflow-contracts"
```

The integration harness uses private coordinator state and the documented local catalog fixture on port 7320. It captures actual Cua outcomes, validates an existing agent-authored broker Go workflow, checks API/MCP/CLI numeric precision, refuses invalid jobs/schedules, and exercises an output-contract failure, promotion, scheduling, restart and a legacy version without schemas. HTTP fixture results do not independently verify native/platform contract integration. The common runner's code path and existing platform regressions provide separate evidence; production-provider behavior remains outside this check.

The typed-contract implementation passed 14 controlled Cua/Go integration checks with three fresh typed cases, numeric precision checks through API/MCP/CLI, input refusal before jobs/schedules, runtime output failure, promotion, scheduling, restart and a legacy untyped workflow. Full race/vet gates passed. Configuration smoke checks and deployment checks were also performed, including loading a legacy version. Actual typed native/hybrid scenarios remain separately unverified, despite shared-runner enforcement. These checks do not complete the full project brief.
