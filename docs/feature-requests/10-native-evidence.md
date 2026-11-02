# Expand native and Android process, IPC and instrumentation evidence

**Priority:** P2

**Work type:** Collector implementation and platform validation

**Requirements:** Application-operation discovery; Collector matrix; Cua Bench integration

**Assessment baseline:** Earlier development snapshot (2026-10-23); revalidate against the selected release candidate.

## Problem and current behavior

macOS AX/logs/signposts and sampled descendants, Linux accessibility/D-Bus, and Android logcat/Perfetto/helper observations exist. Shared/detached helper attribution, broader Linux/Windows process events, selected function traces and device-side loss accounting remain gaps.

## Proposed scope

- Choose collectors needed by representative operations: Windows ETW/UIA, Linux process/tracepoints or permitted uprobes, macOS supported app/log interfaces and Android trace sources.
- Preserve process birth/thread/activity identity, source clocks, explicit links and uncertainty for shared services.
- Expose permission, unsupported source, sampling, overflow and dropped-event coverage through the shared evidence model and Bench bridge.

## Acceptance criteria

- [ ] Each claimed collector has actual platform evidence for a task and relevant helper, with account/process/event filters.
- [ ] Process reuse, detached/shared services, permission loss and collector failure cannot silently misattribute events.
- [ ] Source clocks and loss counts are retained where available; unavailable counts are marked unknown rather than zero.
- [ ] Protected originals remain bounded and separate from redacted ordinary evidence; collection never mutates Cua source or unrelated app state.

## Validation

Use an owned instrumented app and a supported real app per selected platform. Test permission denial, helper restart, overload and Bench roundtrip. Require actual runtime proof for any optional Frida/eBPF integration.

## Dependencies and sequencing

- [Implement Windows browser and native workflow runtime with containment](04-windows-runtime.md)
- [Expand real application operations and protected outcome evaluators](05-real-app-workflows.md)

Dependencies identify relevant scenarios; independent implementation should proceed when hardware or provider access is unavailable.

## Boundaries

Candidate technologies are choices, not a requirement to implement every one. Do not claim all function arguments, causal IPC or protected-process visibility.

## Existing implementation and evidence

- [native-process-capture.md](../native-process-capture.md)
- [macos-logs.md](../macos-logs.md)
- [linux-dbus.md](../linux-dbus.md)
- [android-helpers.md](../android-helpers.md)
- [android-perfetto.md](../android-perfetto.md)
- [android-stream.md](../android-stream.md)

Referenced `outputs/` reports are private local verification artifacts and are intentionally not published with source. Linked documents describe reproduction and measured limits. Acceptance requires fresh evidence for the candidate being closed.
