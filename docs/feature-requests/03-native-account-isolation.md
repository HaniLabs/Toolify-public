# Add verified native and Android account isolation and sign-in recovery

**Priority:** P1

**Work type:** Implementation and real-app validation

**Requirements:** Accounts and credentials; Environments and profiles; Authentication recovery

**Assessment baseline:** Earlier development snapshot (2026-10-23); revalidate against the selected release candidate.

## Problem and current behavior

Owned Android AVDs preserve separate app data, while native applications and physical phones are shared host/device state. Native takeover and Android UI readiness do not verify application account identity.

## Proposed scope

- Define account identity and session-validity adapters for selected native and Android applications.
- Use separate app-data contexts or AVDs where supported; explicitly advertise shared-device limitations and exclusive leases elsewhere.
- Add secure credential entry/reuse, challenge takeover, credential replacement and verified same-job recovery for those adapters.

## Acceptance criteria

- [ ] Two supported app accounts retain independent state across restart/cold boot and cannot read each other evidence or credential material.
- [ ] Shared apps/devices refuse conflicting account operations and never claim arbitrary per-account isolation.
- [ ] Expiry pauses the original job; wrong identity cannot Continue; correct identity resumes with bounded retries.
- [ ] Revocation, disconnect and failure during sign-in leave truthful capability and cleanup states.

## Validation

Run actual authenticated app scenarios on an owned emulator and available native host; include physical-device tests when a selected app requires hardware. Keep credentials out of source and ordinary logs.

## Dependencies and sequencing

- [Validate production account identity, session persistence and credential recovery](02-provider-auth.md)

Dependencies identify relevant scenarios; independent implementation should proceed when hardware or provider access is unavailable.

## Boundaries

Do not clone personal app data or infer authentication from a visible screen title.

## Existing implementation and evidence

- [android-apps.md](../android-apps.md)
- [android-capture.md](../android-capture.md)
- [android-readiness.md](../android-readiness.md)
- [macos-workflows.md](../macos-workflows.md)
- [linux-workflows.md](../linux-workflows.md)

Referenced `outputs/` reports are private local verification artifacts and are intentionally not published with source. Linked documents describe reproduction and measured limits. Acceptance requires fresh evidence for the candidate being closed.
