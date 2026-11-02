# Extend browser evidence to additional contexts and streaming transports

**Priority:** P2

**Work type:** Collector implementation and runtime validation

**Requirements:** Collector matrix; Evidence storage and access; Application-operation discovery

**Assessment baseline:** Earlier development snapshot (2026-10-23); revalidate against the selected release candidate.

## Problem and current behavior

Page CDP, bounded dedicated workers, WebSocket and EventSource collectors exist with protected payloads and provenance. Other tabs/popups, shared/service/blob workers and fetch-based streaming remain incomplete.

## Proposed scope

- Add explicit owner-selected observation policies for required extra targets/worker kinds and streaming APIs.
- Preserve target/session/process/request identities, initiators, source clocks, ordering, redirects and termination/loss reasons.
- Apply account grants, secret redaction, encrypted originals and shared resource budgets to every new event source.

## Acceptance criteria

- [ ] Actual browser fixtures prove supported multi-context requests/messages with no cross-profile leakage.
- [ ] Late attachment, reconnect, buffer limits, unsupported bodies and missing events are visible as coverage limitations.
- [ ] Collector stop/crash drains or reports loss, cleans only owned observers and exports valid Bench references.
- [ ] Operation discovery and fresh Go validation can retrieve supported evidence without asserting timing-only causality.

## Validation

Use deterministic multi-target/streaming fixtures plus one authorized real-site scenario; validate boundaries and evidence search permissions on Mac and Linux, then Windows when available.

## Dependencies and sequencing

No prerequisite feature request; implementation can proceed independently.

Dependencies identify relevant scenarios; independent implementation should proceed when hardware or provider access is unavailable.

## Boundaries

No observation of unrelated browser profiles and no promise of universal resource capture.

## Existing implementation and evidence

- [worker-capture.md](../worker-capture.md)
- [websocket-capture.md](../websocket-capture.md)
- [eventsource-capture.md](../eventsource-capture.md)
- [evidence-search.md](../evidence-search.md)

Referenced `outputs/` reports are private local verification artifacts and are intentionally not published with source. Linked documents describe reproduction and measured limits. Acceptance requires fresh evidence for the candidate being closed.
