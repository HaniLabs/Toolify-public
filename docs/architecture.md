# Architecture

Toolify is a local coordinator. Cua performs computer interaction, external collectors observe available activity, and an external agent uses that evidence to author Go. Toolify supplies permissions, persistence, compilation, validation, execution and recovery.

## Discovery to routine execution

1. An authorized caller selects an account and environment and starts a task/capture.
2. Cua actions and collectors append account/run-scoped evidence, retaining source clocks, relationships and coverage gaps.
3. The agent searches permitted evidence, identifies parameters/prerequisites and submits Go source with an operation contract.
4. The coordinator builds in a constrained toolchain path and compares fresh inputs against independently observed UI outcomes.
5. An owner promotes a validated immutable version. Jobs and schedules retain the selected version and recheck caller authority.
6. Routine jobs use compiled Go and fixed brokers. Expiry or a user challenge pauses for verified recovery; a changed operation requires a new candidate version.

## Source map

| Area | Responsibility |
|---|---|
| `cmd/workflow` | Service, CLI, stdio MCP and private credential/maintenance commands |
| `internal/service` | Account/environment policy, tasks/captures, jobs/schedules, approval, release selection and embedded operator console |
| `internal/cua`, `internal/spaces`, `internal/android` | Bound runtime adapters, exact session/device ownership and lifecycle recovery |
| `internal/collector`, `internal/evidence`, `internal/operation` | Observation, protected/redacted storage, bounded searches and evidence-backed operation candidates |
| `internal/workflow`, `internal/linuxsandbox` | Source admission, build/validation records and platform-specific constrained execution |
| `internal/broker`, `internal/nativebroker`, `internal/interactive`, `internal/hybrid` | Fixed HTTP, app API and Cua operation authority outside saved programs |
| `internal/keyvault`, `internal/appleevents` | Explicit installed-provider coordination and declared macOS automation operations |
| `internal/admission`, `internal/storage`, `internal/jsoncontract`, `internal/jsonvalue` | Shared limits, persistence and strict input/output contracts |
| `integrations` | Bounded Python bridges for Bench, Android and optional network capture |
| `examples` | Agent-authored programs and owned fixtures for specific contracts |
| `scripts` | Setup, repository checks and opt-in real-runtime verifiers |

Most platform logic is behind Go build tags or explicit adapter capability checks. Unsupported paths fail rather than silently using a weaker route. `internal/` packages are implementation details, not a stable public Go SDK; the API contract is documented in [api.md](api.md).

## State and authority

The service owns a private `.state/` directory under an OS lock. Account/environment leases prevent conflicting operations. A workflow source file is untrusted input: compilation does not confer account credentials or unrestricted network/filesystem access. Broker policy and caller grants remain outside the saved process. Effects need their own approval; promotion is not transaction permission.

Ordinary evidence is redacted. Necessary originals and session material have separate encrypted storage, grants and retention rules. Encryption does not protect against a trusted host administrator with access to local keys. Screenshots and arbitrary text may contain secrets.

Recovery distinguishes no dispatch, possible dispatch, verified cleanup and verified outcome. Proving that a process exited cannot prove that an application action did not happen. Uncertain consequential operations must be reconciled before retry.

## Extension rules

Add an adapter or collector for a measured gap, preserving identity, ownership, permissions, clocks and failure reporting. Start with a bounded supported operation and an independent evaluator. Cua remains the interaction framework; Bench remains the recording dependency. An external agent reasons about evidence and writes Go, so additional collectors do not need to implement a universal operation compiler.

See [contributing](../CONTRIBUTING.md), [support](support.md) and the [requirements](project-brief.md) before changing these boundaries.
