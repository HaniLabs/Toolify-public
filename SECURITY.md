# Security policy

Toolify is experimental software that coordinates credentials, browser/device sessions, evidence and compiled workflows. It has not undergone an independent security audit and does not yet have a supported production release series. Security fixes currently target the default development branch; there is no promised response deadline or long-term support window.

## Reporting a vulnerability

**TODO — private reporting contact:** Establish and verify a private vulnerability-reporting route before public release. Do not use a placeholder or submit vulnerability details to a public issue.

A monitored private contact or verified private vulnerability-reporting feature is required before public release.

Use the repository's **Security → Report a vulnerability** action when GitHub private vulnerability reporting is available. Do not submit credentials, real account data or raw browser/device traces.

If that action is unavailable, open an issue titled **Request a private security reporting channel**, with no vulnerability details, affected private systems or exploit material. A maintainer must arrange a private channel before you share the report. This repository does not currently publish a dedicated security mailbox, and an ordinary GitHub issue is not a private reporting channel.

A useful private report includes the affected commit, platform/runtime versions, required privileges, impact, a minimal reproduction using generated data, and whether the issue crosses an account, credential, execution or evidence boundary. Do not test other people's accounts or systems.

## Intended boundaries

- The coordinator is local and binds to loopback. Its owner and host administrator are trusted; it is not a hardened multi-tenant remote service.
- Agent/application tokens have account and operation grants. An owner token is broad authority and should not be given to ordinary integrations.
- Saved Go runs use platform-specific containment and fixed brokers. Linux requires delegated cgroups and Bubblewrap. macOS has different limits, including sampled memory accounting. Browsers, native apps and shared helpers are not all inside the saved-code sandbox.
- Authentication handoff requires the configured account identity. UI success, credential filling or HTTP success alone does not establish that identity.
- Raw evidence is protected separately from redacted search results. Screenshots and arbitrary text are not guaranteed to be secret-free.
- Uncertain effects must be reconciled before retry; cleanup verification does not establish whether an application operation succeeded.

Read the [support matrix](docs/support.md), [execution limits](docs/execution-resources.md), [Linux sandbox](docs/linux-execution-sandbox.md) and [remaining requirements](docs/feature-requests/README.md) before choosing a deployment.

## Before a public release

Review source and Git history for secrets/private data, confirm dependency licenses and notices, enable and verify a private reporting channel, and publish the exact supported capability matrix and test evidence. Repository visibility and release publication are explicit maintainer decisions. A clean secret scan or passing CI is useful evidence, not a security certification.
