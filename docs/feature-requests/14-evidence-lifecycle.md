# Scale evidence indexing and complete protected export and retention workflows

**Priority:** P2

**Work type:** Storage and product implementation

**Requirements:** Evidence storage and access; Cua Bench integration

**Assessment baseline:** Earlier development snapshot (2026-10-23); revalidate against the selected release candidate.

## Problem and current behavior

Encrypted originals, bounded searches, disk-backed payloads, deletion/retention, key rotation and account-scoped in-memory indexes exist. Metadata/index scaling and broader artifact export/UI policies remain incomplete.

## Proposed scope

- Introduce a bounded persistent index or equivalent measured design for metadata growth and restart.
- Expose inspect/export/delete/retention operations with explicit artifact scope, provenance and secret-material handling.
- Preserve active run, credential handoff and saved-version provenance references during maintenance.

## Acceptance criteria

- [ ] Large representative datasets have measured bounded query/restart memory and correct run/action/process/URL/request/resource filtering.
- [ ] Deletion and retention cannot silently invalidate protected active state or verified workflow provenance.
- [ ] Exports are explicit, permission-checked and include version/configuration/clocks/coverage plus content hashes; raw secret-bearing material requires its own authority.
- [ ] Crash, corruption, interrupted key rotation and disk-full tests preserve consistency and documented recovery.

## Validation

Use synthetic volume plus sanitized real collector records; verify account isolation, stable cursors and maintenance under concurrent reads. Keep private artifacts local unless separately authorized for export.

## Dependencies and sequencing

No prerequisite feature request; implementation can proceed independently.

Dependencies identify relevant scenarios; independent implementation should proceed when hardware or provider access is unavailable.

## Boundaries

Multi-host distributed storage and external key custody are optional deployment extensions, not newly imposed full-goal requirements.

## Existing implementation and evidence

- [evidence-search.md](../evidence-search.md)
- [storage-key-rotation.md](../storage-key-rotation.md)
- [status.md](../status.md)

Referenced `outputs/` reports are private local verification artifacts and are intentionally not published with source. Linked documents describe reproduction and measured limits. Acceptance requires fresh evidence for the candidate being closed.
