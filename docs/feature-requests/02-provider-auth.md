# Validate production account identity, session persistence and credential recovery

**Priority:** P1

**Work type:** Implementation and provider interoperability

**Requirements:** Accounts and credentials; Environments and profiles; Authentication recovery

**Assessment baseline:** Earlier development snapshot (2026-10-23); revalidate against the selected release candidate.

## Problem and current behavior

Scoped cookies, owner-imported bearer credentials, nested identity checks and controlled same-job recovery work on Mac and Linux. General production authentication and cookie lifecycle semantics are not established. Linux profile reopen checks now exist; older blanket claims that Linux persistence is untested are superseded.

## Proposed scope

- Define explicit provider contracts for identity, session validity, credential scope/expiry and supported refresh or rotation.
- Support secure credential update, revoke and disconnect across browser and HTTP execution; implement supported OAuth/API-key flows only where selected provider requirements justify them.
- Validate supported session cookies, local storage and other required storage types across graceful restart and crashes; handle partitioning, SameSite and Set-Cookie without broadening scope.
- Complete same-session human challenge takeover, correct-account verification and bounded continuation.

## Acceptance criteria

- [ ] At least one authorized real HTTPS provider passes fresh-input UI/Go comparisons, restart, expiry and credential replacement.
- [ ] A second account cannot observe or use the first account credentials, profile or evidence; concurrent use is refused.
- [ ] Wrong, missing or ambiguous identity prevents dispatch; revoked credentials and disconnected accounts stop admitted access.
- [ ] Required user challenges pause without credential exposure or automatic challenge bypass; unsupported state transfer is reported explicitly.

## Validation

Combine deterministic negative tests with an authorized provider test account and independent outcome checks. Preserve failed attempts. Use provider test environments for writes; do not make irreversible production actions just to benchmark.

## Dependencies and sequencing

- [Complete approved Keyvault login and verified Go credential handoff](01-keyvault-login.md)

Dependencies identify relevant scenarios; independent implementation should proceed when hardware or provider access is unavailable.

## Boundaries

Keyvault is a dependency for saved-password scenarios only; bearer/cookie provider work can proceed independently. No universal OAuth, site acceptance or undetectability claim.

## Existing implementation and evidence

- [bearer-credentials.md](../bearer-credentials.md)
- [scoped-browser-cookies.md](../scoped-browser-cookies.md)
- [profile-persistence.md](../profile-persistence.md)
- [linux-browser.md](../linux-browser.md)
- [linux-hybrid.md](../linux-hybrid.md)

Referenced `outputs/` reports are private local verification artifacts and are intentionally not published with source. Linked documents describe reproduction and measured limits. Acceptance requires fresh evidence for the candidate being closed.
