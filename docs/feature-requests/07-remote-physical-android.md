# Validate remote physical Android hosting and device interruption recovery

**Priority:** P1

**Work type:** Real-host validation with required implementation fixes

**Requirements:** Physical Android devices; Environments and profiles; Authentication recovery

**Assessment baseline:** Earlier development snapshot (2026-10-23); revalidate against the selected release candidate.

## Problem and current behavior

Pinned-host-key restricted SSH transport, serial leases, durable receipts and product remote workflows pass real loopback SSH/emulator tests. A local physical Android device passes Settings battery UI/Go checks. Separate physical remote hosts, WAN failures, arbitrary physical apps and hot-unplug recovery remain unverified.

## Proposed scope

- Provision a dedicated authenticated remote host with explicit device mappings, pinned host identity and restricted test credentials.
- Exercise physical USB and remote capture, takeover, saved workflow execution and cleanup under network/device interruptions.
- Add bounded device registration/readiness diagnostics and any measured lifecycle fixes.

## Acceptance criteria

- [ ] A separate host and actual phone pass fresh UI/Go comparisons, restart, delegation, cancel and revoke checks.
- [ ] Hot unplug, lock/sleep, reboot, transport reuse, delayed SSH replies and host-key changes cannot control a replacement device or replay an uncertain command.
- [ ] Lease release/cleanup acknowledgements survive both coordinator and host interruption; unresolved state remains fenced.
- [ ] No device debugging endpoint is exposed to an untrusted network; unrelated devices, apps and user data remain intact.

## Validation

Requires a separate approved host and test phone. Preserve existing local tests as regression evidence. Record physical versus emulator and LAN/WAN coverage separately.

## Dependencies and sequencing

No prerequisite feature request; implementation can proceed independently.

Dependencies identify relevant scenarios; independent implementation should proceed when hardware or provider access is unavailable.

## Boundaries

The previous local-only validation preference is respected until remote hardware/access is supplied; local loopback tests cannot close this issue.

## Existing implementation and evidence

- [android-remote-host.md](../android-remote-host.md)
- [android-remote-control.md](../android-remote-control.md)
- [android-remote-capture.md](../android-remote-capture.md)
- [android-usb.md](../android-usb.md)
- [android-readiness.md](../android-readiness.md)

Referenced `outputs/` reports are private local verification artifacts and are intentionally not published with source. Linked documents describe reproduction and measured limits. Acceptance requires fresh evidence for the candidate being closed.
