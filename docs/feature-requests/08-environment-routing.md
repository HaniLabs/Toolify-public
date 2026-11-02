# Add browser proxy routing, supported VPN routes and portable environment settings

**Priority:** P2

**Work type:** Implementation and platform validation

**Requirements:** Environments and profiles

**Assessment baseline:** Earlier development snapshot (2026-10-23); revalidate against the selected release candidate.

## Problem and current behavior

Go HTTP SOCKS5 routing and owned Android HTTP proxy preferences work. Owned-page settings include viewport/window, timezone, locale and language preferences. Browser proxy selection, VPN selection, browser/OS language and settings outside measured platforms remain gaps.

## Proposed scope

- Add explicit immutable routing configuration for supported Cua browser environments without relying on ambient proxy variables.
- Support separate VPN routes only where the deployment can prove network separation and report unsupported combinations.
- Validate persistent settings across supported browser/native/Android environments, including worker/popup limitations and exact readback.

## Acceptance criteria

- [ ] Independent observations confirm selected egress/DNS behavior and no silent direct fallback after route failure.
- [ ] Two environments can retain distinct supported routes/settings through restart without cross-account mixing.
- [ ] Authentication/identity checks and workflow operations follow the intended route and preserve destination/TLS checks.
- [ ] Unsupported dimensions, language scopes, worker settings or VPN isolation fail explicitly; measured effective settings are recorded with evidence.

## Validation

Use owned proxy/VPN endpoints and controlled destination servers with connection receipts, outage tests and fresh captures on each supported platform.

## Dependencies and sequencing

- [Implement Windows browser and native workflow runtime with containment](04-windows-runtime.md)
- [Finish persistent Linux deployment, portability and capability validation](16-linux-deployment.md)

Dependencies identify relevant scenarios; independent implementation should proceed when hardware or provider access is unavailable.

## Boundaries

An Android HTTP preference is not traffic containment; Intl locale is not browser chrome language; routing is not an undetectability promise.

## Existing implementation and evidence

- [http-proxy-routing.md](../http-proxy-routing.md)
- [android-proxy.md](../android-proxy.md)
- [browser-settings.md](../browser-settings.md)
- [language-preferences.md](../language-preferences.md)

Referenced `outputs/` reports are private local verification artifacts and are intentionally not published with source. Linked documents describe reproduction and measured limits. Acceptance requires fresh evidence for the candidate being closed.
