# Extend device and native network discovery beyond controlled cleartext HTTP

**Priority:** P2

**Work type:** Collector and operation-discovery implementation

**Requirements:** Cross-platform network; Application-operation discovery; Evidence storage and access

**Assessment baseline:** Earlier development snapshot (2026-10-23); revalidate against the selected release candidate.

## Problem and current behavior

The owned-emulator proxy captures selected literal cleartext HTTP origins; protected exact-value dependency discovery and Android-to-Go HTTP admission work. HTTPS discovery, DNS origins, upstream proxy auth, USB/remote collection and app/process attribution remain gaps.

## Proposed scope

- Add explicitly authorized HTTPS and routing topologies needed for selected owned apps, with accurate encrypted/decoded coverage reports.
- Support bounded DNS/upstream proxy configuration and USB/remote paths where attribution and cleanup can be established.
- Extend prerequisite mapping only with evidence-backed transformations and fresh outcome validation.

## Acceptance criteria

- [ ] Selected supported HTTPS traffic yields redacted events and encrypted originals; pinned/unsupported traffic is reported honestly.
- [ ] Destination, credential and certificate trust boundaries prevent scope expansion; temporary routing/trust changes are explicitly owned and recoverable.
- [ ] Shared flows do not become app-attributed without evidence; device/process/source identity and uncertainty are preserved.
- [ ] Fresh Go outcomes verify the inferred operation after dynamic prerequisite expiry and recovery, with API/MCP permission checks.

## Validation

Use owned TLS services/apps and approved device environments; test rejected certificates, pinning, redirect/DNS changes, helper failure and interrupted cleanup. Do not intercept personal traffic.

## Dependencies and sequencing

- [Validate remote physical Android hosting and device interruption recovery](07-remote-physical-android.md)
- [Add browser proxy routing, supported VPN routes and portable environment settings](08-environment-routing.md)

Dependencies identify relevant scenarios; independent implementation should proceed when hardware or provider access is unavailable.

## Boundaries

Do not defeat certificate pinning as a generic feature or equate captured encrypted bytes with decoded application semantics.

## Existing implementation and evidence

- [http-capture.md](../http-capture.md)
- [network-operation-discovery.md](../network-operation-discovery.md)
- [android-http-workflows.md](../android-http-workflows.md)
- [android-proxy.md](../android-proxy.md)

Referenced `outputs/` reports are private local verification artifacts and are intentionally not published with source. Linked documents describe reproduction and measured limits. Acceptance requires fresh evidence for the candidate being closed.
