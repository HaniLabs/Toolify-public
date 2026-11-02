# Complete approved Keyvault login and verified Go credential handoff

**Priority:** P1

**Work type:** Implementation and real-provider validation

**Requirements:** Accounts and credentials; Authentication recovery

**Assessment baseline:** Earlier development snapshot (2026-10-23); revalidate against the selected release candidate.

## Problem and current behavior

Signed provider readiness, exact owned-browser binding, consent coordination, journals and public continuation controls exist. One generated test credential was imported. The latest real login attempt ended uncertain, recorded zero fixture sign-ins and closed its capture; no live approval can be resumed. Controlled refusal and crash tests do not prove password delivery.

## Proposed scope

- Complete the installed signed Cua provider path for a new explicitly authorized login attempt; retain the historical uncertain receipt.
- Bind consent, account, browser, form and origin throughout delivery, then independently verify identity before issuing a scoped handoff.
- Expose truthful pending, denied, expired, uncertain and verified states through API/MCP/CLI and the console. Define narrowly scoped unattended rules only through supported provider consent.

## Acceptance criteria

- [ ] An actual approved provider request fills/submits only the intended owned session; protected evidence proves delivery without revealing the password.
- [ ] Wrong identity, rejected consent, timeout and stale/closed captures cannot issue usable handoffs or replay submission.
- [ ] A fresh saved Go read matches the authenticated UI outcome after identity verification; expiry recovery retains the intended job/session.
- [ ] Crash tests around request, approval, delivery and identity persistence preserve uncertainty and exclusive ownership.

## Validation

Use one generated credential and an owned test site with the real signed provider, followed by a permitted provider integration. Exercise API/MCP/CLI and console continuation. Record provider/runtime versions and distinguish provider results from synthetic replies.

## Dependencies and sequencing

No prerequisite feature request; implementation can proceed independently.

Dependencies identify relevant scenarios; independent implementation should proceed when hardware or provider access is unavailable.

## Boundaries

Do not bypass macOS consent, replay the closed attempt, import personal vaults, or embed/redistribute Cua Keyvault under an assumed license.

## Existing implementation and evidence

- [keyvault-login-coordination.md](../keyvault-login-coordination.md)
- [keyvault-readiness.md](../keyvault-readiness.md)
- [spaces-browser-binding.md](../spaces-browser-binding.md)
- [scoped-browser-cookies.md](../scoped-browser-cookies.md)

Referenced `outputs/` reports are private local verification artifacts and are intentionally not published with source. Linked documents describe reproduction and measured limits. Acceptance requires fresh evidence for the candidate being closed.
