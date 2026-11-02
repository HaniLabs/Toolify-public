# Enforce aggregate account and browser/helper resource budgets

**Priority:** P1

**Work type:** Runtime implementation and stress validation

**Requirements:** Generated Go workflows; constrained execution and runtime budgets

**Assessment baseline:** Earlier development snapshot (2026-10-23); revalidate against the selected release candidate.

## Problem and current behavior

Linux saved Go uses mandatory delegated cgroups, namespaces and broker constraints. Mac saved Go has Seatbelt, CPU limits and sampled RSS checks. Admission reserves declared Go memory, but browsers/helpers and aggregate account usage are not fully bounded; Mac sampling is not hard physical memory isolation.

## Proposed scope

- Account for browser, collector and platform-helper lifetimes alongside saved Go execution.
- Define per-account/service admission, process, CPU, memory and disk/output limits with explicit platform enforcement strength.
- Use supported hard limits where available; otherwise refuse unsupported guarantees or provide a documented isolated execution option.

## Acceptance criteria

- [ ] Concurrent jobs and helper-fork workloads cannot bypass declared admission/account limits; waiting work remains bounded.
- [ ] Cancellation, crashes and coordinator restart release or retain reservations according to proven ownership without killing shared Cua/app processes.
- [ ] Receipts identify charged process groups/cgroups, final usage, enforcement method and unaccounted/shared-host limitations.
- [ ] Out-of-memory, disk-full and process exhaustion produce truthful terminal/uncertain states and preserve saved workflows/evidence.

## Validation

Use kernel-level stress tests on Linux and supported Mac enforcement checks; add Windows validation with its runtime. Run serial heavy tests on constrained developer hardware.

## Dependencies and sequencing

- [Implement Windows browser and native workflow runtime with containment](04-windows-runtime.md)

Dependencies identify relevant scenarios; independent implementation should proceed when hardware or provider access is unavailable.

## Boundaries

Do not relabel sampled RSS as hard isolation or count a shared daemon budget as per-job containment.

## Existing implementation and evidence

- [linux-execution-sandbox.md](../linux-execution-sandbox.md)
- [execution-admission.md](../execution-admission.md)
- [memory-budgets.md](../memory-budgets.md)
- [execution-resources.md](../execution-resources.md)

Referenced `outputs/` reports are private local verification artifacts and are intentionally not published with source. Linked documents describe reproduction and measured limits. Acceptance requires fresh evidence for the candidate being closed.
