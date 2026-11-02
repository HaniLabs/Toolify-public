# Make execution audit coverage crash-aware and storage-bounded

**Priority:** P1

**Work type:** Durability and operations implementation

**Requirements:** API, MCP and operations; Audit execution and evidence access

**Assessment baseline:** Earlier development snapshot (2026-10-23); revalidate against the selected release candidate.

## Problem and current behavior

Owner-only audit queries/status, synced completion records and writer-failure fencing exist. Calls can crash before completion records; logging failures leave gaps. Rotation/retention and historical completeness are not established.

## Proposed scope

- Record durable intent/dispatch/completion transitions where required for meaningful execution and evidence-access auditing.
- Expose incomplete/unknown events and write failures without converting an already executed effect into a retriable action.
- Add bounded rotation, retention and disk quotas compatible with active readers and restart recovery.

## Acceptance criteria

- [ ] Injected crashes before/after dispatch produce a reconstructable known-or-unknown history without false success or silent replay.
- [ ] Audit queries remain scoped, bounded and secret-free across rotated files, restart and failed writes.
- [ ] Disk-full, missing/replaced files and corruption preserve diagnostics and a documented recovery path.
- [ ] Operation acceptance, worker return and independently verified business outcome are separate observations.

## Validation

Run fault-injection and actual routine/scheduled Cua/Go jobs, protected evidence access, revocation and audit pagination across rotation. Demonstrate bounded growth.

## Dependencies and sequencing

No prerequisite feature request; implementation can proceed independently.

Dependencies identify relevant scenarios; independent implementation should proceed when hardware or provider access is unavailable.

## Boundaries

Tamper-evident remote ledgers and distributed consensus are optional hardening, not prerequisites from the brief; a local hash is not protection against a privileged host owner.

## Existing implementation and evidence

- [audit.md](../audit.md)
- [transactions.md](../transactions.md)
- [owner-token-rotation.md](../owner-token-rotation.md)

Referenced `outputs/` reports are private local verification artifacts and are intentionally not published with source. Linked documents describe reproduction and measured limits. Acceptance requires fresh evidence for the candidate being closed.
