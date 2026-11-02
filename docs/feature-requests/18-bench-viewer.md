# Extend Bench evidence navigation with live updates and protected attachments

**Priority:** P3

**Work type:** Later viewer extension and upstream coordination

**Requirements:** Cua Bench integration; later viewer extensions

**Assessment baseline:** Earlier development snapshot (2026-10-23); revalidate against the selected release candidate.

## Problem and current behavior

Completed traces use the existing recorder/bridge/viewer with source IDs, timestamps and artifact references. Live updates, richer attachment previews and linked platform trace navigation are later requirements, not a replacement for the working completed-trace path.

## Proposed scope

- Define an adapter-compatible event/artifact interface for incremental updates and links to protected original traces.
- Add selected summaries and previews that preserve source/ingestion times and evidence relationship basis.
- Prepare broadly reusable upstream proposals separately from product-owned account/evidence access.

## Acceptance criteria

- [ ] A live capture can expose bounded incremental records without corrupting the completed dataset or changing source ordering claims.
- [ ] Large traces remain external artifacts with hashes and explicit retrieval authorization; secrets never appear through preview defaults.
- [ ] Selecting an event navigates to supported related action/request/process/artifact evidence and shows inferred versus explicit relationships.
- [ ] Disconnect, dropped events and flush/save failure are visible; completed offline viewer export still works.

## Validation

Use real browser/native/device collector records and the actual pinned recorder/viewer. Test overload, reconnect, inaccessible artifacts and completed-export compatibility.

## Dependencies and sequencing

- [Extend browser evidence to additional contexts and streaming transports](09-browser-evidence.md)
- [Expand native and Android process, IPC and instrumentation evidence](10-native-evidence.md)
- [Scale evidence indexing and complete protected export and retention workflows](14-evidence-lifecycle.md)

Dependencies identify relevant scenarios; independent implementation should proceed when hardware or provider access is unavailable.

## Boundaries

Do not modify the separate read-only Cua checkout or conflate an upstream proposal/fork test with accepted upstream functionality. This is a later-phase extension.

## Existing implementation and evidence

- [dependencies.md](../dependencies.md)
- [evidence-search.md](../evidence-search.md)
- [integration-gaps.md](../integration-gaps.md)

Referenced `outputs/` reports are private local verification artifacts and are intentionally not published with source. Linked documents describe reproduction and measured limits. Acceptance requires fresh evidence for the candidate being closed.
