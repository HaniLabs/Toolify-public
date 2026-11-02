# Implement Windows browser and native workflow runtime with containment

**Priority:** P1

**Work type:** Platform implementation and hardware validation

**Requirements:** Environments and profiles; Collector matrix; Generated Go workflows

**Assessment baseline:** Earlier development snapshot (2026-10-23); revalidate against the selected release candidate.

## Problem and current behavior

The working host paths are macOS and Linux. Other-platform process ownership and cleanup helpers refuse unsupported execution. Windows needs implementation, not just a test run.

## Proposed scope

- Implement Windows-specific exact process/birth identity, owned-profile CDP discovery, process-tree cleanup and durable restart fences.
- Integrate Cua native UI observations and selected Windows application/COM/RPC operations with truthful capability reports.
- Implement constrained saved-Go execution, fixed operation brokers, child cleanup and enforced resource limits.
- Provide useful Windows ETW/UI Automation evidence for the selected supported operation.

## Acceptance criteria

- [ ] An actual Windows host completes discovery, protected validation and repeated saved Go execution through API/MCP/CLI.
- [ ] Browser profiles persist and isolate two accounts; native operations retain exact app/window identity.
- [ ] Filesystem, network, process escape, resource exhaustion and cancellation checks fail safely.
- [ ] Coordinator crashes at ownership/dispatch checkpoints fence uncertain sessions; recovery preserves unrelated apps and never replays uncertain effects.

## Validation

Use a real Windows VM or machine with Cua permissions. Record architecture, OS/runtime versions and actual execution receipts; cross-compilation or mocked APIs cannot satisfy acceptance.

## Dependencies and sequencing

No prerequisite feature request; implementation can proceed independently.

Dependencies identify relevant scenarios; independent implementation should proceed when hardware or provider access is unavailable.

## Boundaries

Do not introduce a replacement GUI framework, attach by guessed window title, or claim every COM method is observable.

## Existing implementation and evidence

- [linux-browser.md](../linux-browser.md)
- [macos-capture.md](../macos-capture.md)
- [linux-execution-sandbox.md](../linux-execution-sandbox.md)
- [integration-gaps.md](../integration-gaps.md)

Referenced `outputs/` reports are private local verification artifacts and are intentionally not published with source. Linked documents describe reproduction and measured limits. Acceptance requires fresh evidence for the candidate being closed.
