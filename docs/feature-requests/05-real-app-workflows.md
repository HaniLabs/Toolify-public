# Expand real application operations and protected outcome evaluators

**Priority:** P1

**Work type:** Implementation and application interoperability

**Requirements:** Interactive discovery; Application-operation discovery; Generated Go workflows; Validation

**Assessment baseline:** Earlier development snapshot (2026-10-23); revalidate against the selected release candidate.

## Problem and current behavior

The product supports controlled browser/native/Android examples, TextEdit reads, declared Apple Event/D-Bus operations and Settings battery reads. Typed contracts and version promotion exist; general operation shapes, rich visual/list outcomes and real app semantics are limited.

## Proposed scope

- Select representative authorized browser, native and Android tasks and document supported parameterized contracts.
- Add only the required API/IPC/interactive operations and independent outcome evaluators, including bounded lists or visual assertions where appropriate.
- Extend Android input/provisioning when selected apps need Unicode, package updates or split packages, with explicit capability/refusal behavior.
- Record dynamic prerequisites and compare changed inputs across independent discovery and validation captures.

## Acceptance criteria

- [ ] Each selected workflow has source/build/evidence provenance, typed input/output and explicit operation/account grants.
- [ ] Fresh held-out inputs and sessions produce independently verified business outcomes, not just HTTP success or matching packets.
- [ ] Expired prerequisites are reacquired safely; invalid input, unsupported outcomes and revoked grants cannot promote a version.
- [ ] Routine runs use saved Go without a model call; restart, cancellation and recovery preserve the accepted version and account.

## Validation

Maintain a named application/task support matrix. Use actual installed apps and Cua observations with fresh state; retain controlled fixtures as regression tests without presenting them as production coverage.

## Dependencies and sequencing

- [Add verified native and Android account isolation and sign-in recovery](03-native-account-isolation.md)

Dependencies identify relevant scenarios; independent implementation should proceed when hardware or provider access is unavailable.

## Boundaries

No universal app understanding or deterministic trace-to-Go compiler. Read-only real-app expansion can proceed before authenticated app support.

## Existing implementation and evidence

- [macos-read.md](../macos-read.md)
- [macos-appleevent-workflows.md](../macos-appleevent-workflows.md)
- [linux-dbus-operations.md](../linux-dbus-operations.md)
- [android-workflows.md](../android-workflows.md)
- [android-input.md](../android-input.md)
- [workflow-contracts.md](../workflow-contracts.md)
- [operation-discovery.md](../operation-discovery.md)

Referenced `outputs/` reports are private local verification artifacts and are intentionally not published with source. Linked documents describe reproduction and measured limits. Acceptance requires fresh evidence for the candidate being closed.
