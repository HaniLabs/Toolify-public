# Validated workflow releases

An account can select a current immutable version for each workflow name. The owner uses `workflow.promote`; callers use `workflow.resolve` to inspect the selection or `workflow.run` with `workflow_name` to resolve and queue it. Explicit `version_id` runs continue to work for any appropriately validated and authorized version.

A newly created or built version does not replace the current selection. `workflow.create` accepts optional `supersedes` referencing a version in the same account and workflow name. This records repair lineage, without copying code, inheriting validation or selecting the candidate. The agent supplies the new Go source and evidence.

## Promotion and rollback

First validate the candidate through the existing platform outcome path. Promotion requires a built/validated version with 2–20 distinct, successful and internally consistent outcome cases. Source and executable bytes must match their recorded hashes. Current environment policy and operation contracts must still authorize that version.

```json
{"operation":"workflow.promote","arguments":{"account_id":"my-account","version_id":"VALIDATED_VERSION_ID","expected_revision":0}}
```

The first selection uses revision 0. Each successful selection increments the release revision, including rollback or selecting the same version again. Resolve the current selection before replacing it:

```json
{"operation":"workflow.resolve","arguments":{"account_id":"my-account","workflow_name":"catalog"}}
```

The returned record contains the selected version, previous selected version, revision, update time, selecting principal and a digest of the sealed version metadata. Supply that revision to `workflow.promote` with the replacement version ID. A stale or missing revision is refused. Rollback uses the same operation and current revision to select an earlier validated version; revisions never move backward, preventing an old request from becoming valid after a rollback.

Promotion is owner-only and cannot be delegated through account grants. Creation, build, validation, execution and read permissions retain their existing account scope. Resolving a name grants no execution authority. Named runs independently recheck the caller's actual HTTP/native/UI operation grants; the owner's promotion never lends the owner's authority to another principal.

## Sealing and persistence

Promotion seals the candidate's build and validation record before selecting it. Sealed versions refuse build and validation mutations, including asynchronous validation record writes. Repair requires another version. Rebuilding an unsealed candidate clears its earlier validation; the resulting build needs fresh validation before promotion.

Public build, validation and promotion operations are serialized so selection cannot interleave with an unfinished public validation batch. Pending asynchronous write-validation jobs also prevent selection. Manager metadata mutations are serialized, and version metadata uses private, synced atomic replacement.

The sealed version and selected release live in separate durable files. If sealing succeeds but selection fails, the prior selection remains current; the candidate may remain sealed and can be selected by retrying with the still-current revision. A state rename followed by a directory-sync error retains the installed selection in memory while reporting the durability error. Inspect `workflow.resolve` after an ambiguous failure before deciding whether to retry.

Release records persist in service state. Name resolution checks account/name, seal and validation state, plus the sealed metadata digest. Changed or missing selected metadata fails closed. Execution separately retains the existing executable-integrity check and sandbox. These hashes detect mismatches; they do not defend against a trusted host administrator rewriting every state file and hash.

## Execution and schedules

```json
{"operation":"workflow.run","arguments":{"account_id":"my-account","workflow_name":"catalog","input":{"query":"blue"}}}
```

Supply exactly one of `workflow_name` or `version_id`. A named call resolves once; its accepted job stores the exact version ID. Subsequent promotions cannot switch that job during execution or recovery. Existing schedules remain pinned to their explicit version IDs and require explicit replacement to use another version. Write executions still require their existing individual approval/reconciliation flow; promotion is not transaction approval.

`workflow.list` adds `selected`, `release_revision`, `sealed` and `supersedes` summary fields. MCP exposes the promotion/resolution tools and named-run selector. The CLI uses the same operations and JSON input, for example:

```sh
printf '%s\n' '{"account_id":"my-account","workflow_name":"catalog"}' | work/workflow call workflow.resolve
```

The operator console continues to run explicitly selected version IDs. Release administration is currently through API/MCP/CLI.

## Verification

```sh
GOMODCACHE="$PWD/work/go-mod-cache" work/tools/go/bin/go build -race -o work/workflow-releases ./cmd/workflow
GOMODCACHE="$PWD/work/go-mod-cache" work/venv/bin/python scripts/verify_releases.py
```

The private-service verifier captures a read-only catalog through real Cua, builds the existing agent-authored Go implementation, compares three fresh outcomes, and selects it. A deliberately incorrect replacement fails outcome validation and cannot replace the working selection. A repaired version records its parent, is validated against another fresh capture and is then selected. An already accepted job and a future schedule retain the first version. Delegated execution still needs its own operation grant. A named MCP run uses the new version; restart and CLI resolution retain the selection; rollback selects the old sealed version and a new named job completes with it.

`outputs/workflow-release-checks.json` records that controlled integration. Go race tests separately exercise concurrent compare-and-swap selection, stale revisions after rollback, failed state installation/retry, cross-account and owner-only boundaries, incomplete validation, sealed mutation, integrity mismatch and ambiguous run selectors. This does not establish automatic agent repair, production provider contracts or missing native/platform adapters.
