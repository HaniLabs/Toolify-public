# Complete agent discovery and repair handoff with operator lifecycle controls

**Priority:** P2

**Work type:** Product integration and end-to-end validation

**Requirements:** Interactive discovery; Generated Go workflows; API, MCP and operations

**Assessment baseline:** Earlier development snapshot (2026-10-23); revalidate against the selected release candidate.

## Problem and current behavior

Natural-language task coordination, external-agent evidence tools, arbitrary admitted Go submission, build/validation, immutable releases, repair lineage and rollback exist. The console and internal agent-host integration do not yet cover the complete onboarding, repair and administration journey.

## Proposed scope

- Define a supported external-agent handoff for discovery, evidence retrieval, source authoring and failure diagnosis/repair.
- Complete operator workflows for verified sign-in, credential lifecycle, release selection/rollback, schedules and supported native/device takeover.
- Present current job/account/permission/uncertainty states and useful diagnostics without exposing secrets or implementation internals unnecessarily.

## Acceptance criteria

- [ ] An agent handles a new task using evidence, submits Go, validates held-out outcomes and runs the saved workflow without a model on normal execution.
- [ ] A deliberately changed app/provider contract triggers a bounded repair into a new version; failed validation preserves the working release and accepted jobs.
- [ ] Owner-approved promotion/rollback and schedule editing are revision-safe and enforce the same backend permissions across all surfaces.
- [ ] A user can complete supported challenge/takeover/recovery flows and distinguish stale state, denied access and unknown outcomes.

## Validation

Run one complete real-app lifecycle and one controlled failure/repair scenario through the actual console and API/MCP/CLI. Verify accessibility and small-screen usability for the supported views.

## Dependencies and sequencing

- [Complete approved Keyvault login and verified Go credential handoff](01-keyvault-login.md)
- [Validate production account identity, session persistence and credential recovery](02-provider-auth.md)
- [Expand real application operations and protected outcome evaluators](05-real-app-workflows.md)
- [Support approved production and native operations with outcome reconciliation](06-consequential-operations.md)

Dependencies identify relevant scenarios; independent implementation should proceed when hardware or provider access is unavailable.

## Boundaries

Do not build a deterministic code generator or require a model call on every normal run. Existing versioning and console features should be extended, not replaced.

## Existing implementation and evidence

- [console.md](../console.md)
- [account-onboarding.md](../account-onboarding.md)
- [workflow-releases.md](../workflow-releases.md)
- [workflow-contracts.md](../workflow-contracts.md)
- [api.md](../api.md)

Referenced `outputs/` reports are private local verification artifacts and are intentionally not published with source. Linked documents describe reproduction and measured limits. Acceptance requires fresh evidence for the candidate being closed.
