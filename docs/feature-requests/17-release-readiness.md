# Publish reproducible installation, platform checks and release evidence

**Priority:** P2

**Work type:** Packaging and verification infrastructure

**Requirements:** Packaging and upstream strategy; Delivery sequence and success criteria

**Assessment baseline:** Earlier development snapshot; revalidate against the selected release candidate.

## Problem and current behavior

The independent repository has a license, pinned adapters, bootstrap scripts and extensive local verifiers. Platform support and deployment evidence are scattered across milestone documents; fresh-machine installation, portable release artifacts and ongoing platform validation need consolidation.

## Proposed scope

- Create a current supported-capability matrix and reproducible installation/service upgrade guidance tied to exact source/runtime versions.
- Add appropriate automated build/race/vet/contract checks and opt-in real-host integration jobs with sanitized evidence summaries.
- Review redistribution boundaries and notices for exact dependencies, particularly installed Cua Keyvault versus embedding, and keep Cua source independent.
- Measure routine saved-Go latency/model use against discovery for representative equivalent outcomes.

## Acceptance criteria

- [ ] A fresh supported machine can install, verify prerequisites, execute a documented task and upgrade/rollback without losing private state.
- [ ] Release artifacts identify source commit, hashes, dependency pins/licenses and actual tested platform coverage.
- [ ] CI distinguishes unit/synthetic tests, real Cua runtime tests, skipped external prerequisites and failed/canceled checks.
- [ ] Published reports contain no credentials/raw private evidence and include comparable outcome, latency and model-call measurements.

## Validation

Run clean installation and preservation tests on each claimed supported host. Keep hardware/provider tests gated on explicitly configured resources; absence must be reported, not silently counted as passing.

## Dependencies and sequencing

- [Implement Windows browser and native workflow runtime with containment](04-windows-runtime.md)
- [Finish persistent Linux deployment, portability and capability validation](16-linux-deployment.md)

Dependencies identify relevant scenarios; independent implementation should proceed when hardware or provider access is unavailable.

## Boundaries

No permanent Cua fork, bundled proprietary/conditionally licensed component assumption, or claim that configured CI is executed CI. Upstream proposals belong in separate explicitly authorized work.

## Existing implementation and evidence

- [dependencies.md](../dependencies.md)
- [status.md](../status.md)
- [linux-hybrid.md](../linux-hybrid.md)

Referenced `outputs/` reports are private local verification artifacts and are intentionally not published with source. Linked documents describe reproduction and measured limits. Acceptance requires fresh evidence for the candidate being closed.
