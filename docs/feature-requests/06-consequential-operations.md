# Support approved production and native operations with outcome reconciliation

**Priority:** P1

**Work type:** Implementation and provider validation

**Requirements:** Validation and consequential actions; API, MCP and operations

**Assessment baseline:** Earlier development snapshot (2026-10-23); revalidate against the selected release candidate.

## Problem and current behavior

One controlled authenticated loopback POST supports exact-plan approval, durable intent and independent receipt reconciliation. General providers, native transactions, multiple effects and mixed UI/HTTP writes are not established.

## Proposed scope

- Define immutable effect plans with target, account, final details, amounts/recipients when applicable, limits, expiry and version/policy binding.
- Extend approval and reconciliation to selected provider, native or hybrid operations with independent outcome readers.
- Persist uncertainty before dispatch and inspect resulting state before any retry; define partial completion for multiple effects.

## Acceptance criteria

- [ ] The owner sees and approves exact final details; changing account, input, target, version or policy invalidates approval.
- [ ] Dropped responses, process crashes and user cancellation cannot cause duplicate effects or silent retries.
- [ ] Independent receipts/state distinguish confirmed success, confirmed non-submission and unresolved outcomes.
- [ ] Approval, denial, expiry, revocation and reconciliation work consistently through API/MCP/CLI and console.

## Validation

Use a provider sandbox or reversible owned test operation. Inject failure before/after submission and during reconciliation; verify effect count independently. Never repeat irreversible live actions as a test.

## Dependencies and sequencing

- [Validate production account identity, session persistence and credential recovery](02-provider-auth.md)
- [Expand real application operations and protected outcome evaluators](05-real-app-workflows.md)
- [Make execution audit coverage crash-aware and storage-bounded](13-audit-durability.md)

Dependencies identify relevant scenarios; independent implementation should proceed when hardware or provider access is unavailable.

## Boundaries

A promoted workflow is not permission to make a transaction; read-only assurance alone cannot authorize arbitrary button effects.

## Existing implementation and evidence

- [transactions.md](../transactions.md)
- [hybrid-runtime.md](../hybrid-runtime.md)
- [macos-workflows.md](../macos-workflows.md)
- [workflow-releases.md](../workflow-releases.md)

Referenced `outputs/` reports are private local verification artifacts and are intentionally not published with source. Linked documents describe reproduction and measured limits. Acceptance requires fresh evidence for the candidate being closed.
