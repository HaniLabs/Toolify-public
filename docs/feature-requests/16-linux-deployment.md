# Finish persistent Linux deployment, portability and capability validation

**Priority:** P1

**Work type:** Deployment implementation and real-runtime validation

**Requirements:** Environments and profiles; Generated Go workflows; API, MCP and operations

## Problem and current behavior

Ubuntu arm64 has actual native, browser, HTTP, interactive and hybrid workflow validation with Linux sandbox receipts. Tests used temporary product services; no persistent Linux production service is claimed. Cua 0.38 refuses trusted background clicks; the tested DOM route is an explicit owner choice.

## Proposed scope

- Provide a persistent Linux service deployment with private Cua configuration, delegated cgroups, stable state and upgrade/restart procedures.
- Validate the selected supported distributions/architectures and desktop session requirements; add amd64 execution evidence.
- Document and resolve supported input-delivery and VM lifecycle constraints without silent route fallback or destructive disk recreation.

## Acceptance criteria

- [ ] Clean install, reboot, service upgrade and rollback preserve accounts, evidence, saved versions, profile leases and device ownership.
- [ ] All four execution modes pass actual supported-host discovery-to-Go validation and resource/cleanup checks.
- [ ] Trusted input is proven on a supported runtime or advertised unavailable; synthetic delivery remains an immutable explicit policy selection.
- [ ] Stopped/unreachable environments and interrupted ownership are recoverable without deleting persistent data or replaying uncertain effects.

## Validation

Use the existing Ubuntu arm64 evidence as baseline, then test a persistent deployment and a real amd64 host. Record runtime/kernel/desktop versions and separate provider authentication coverage.

## Dependencies and sequencing

No prerequisite feature request; implementation can proceed independently.

Dependencies identify relevant scenarios; independent implementation should proceed when hardware or provider access is unavailable.

## Boundaries

Do not reopen already completed Linux browser/hybrid implementation as missing; other distributions are claimed only after measured verification.

## Existing implementation and evidence

- [linux-host.md](../linux-host.md)
- [linux-browser.md](../linux-browser.md)
- [linux-hybrid.md](../linux-hybrid.md)
- [linux-execution-sandbox.md](../linux-execution-sandbox.md)
- [space-readiness.md](../space-readiness.md)

Referenced `outputs/` reports are private local verification artifacts and are intentionally not published with source. Linked documents describe reproduction and measured limits. Acceptance requires fresh evidence for the candidate being closed.
